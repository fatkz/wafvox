package sim

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"wafcore/internal/waf"
	"wafcore/internal/waf/custom"
	"wafcore/internal/waf/custom/customfake"
)

const (
	restBearerPath = "/custom_rest/bearer"
	restOAuthPath  = "/custom_rest/oauth2"
	restHMACPath   = "/custom_rest/hmac"
	oauthClient    = "wafsim-agent"
	hmacKeyID      = "wafsim-1"
)

func encode(value any) json.RawMessage {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic(err)
	}
	return json.RawMessage(bytes.TrimSpace(buffer.Bytes()))
}

func (s *Sim) scopeBlock(binding Binding) map[string]any {
	return map[string]any{"environment": s.opts.Environment, "host": binding.Host, "method": binding.Method, "path": binding.Path}
}

func (s *Sim) restTemplate(binding Binding, auth map[string]any) json.RawMessage {
	key := map[string]any{"Idempotency-Key": "{operation_id}"}
	return encode(map[string]any{
		"version": 1, "connector": custom.ProviderREST, "name": "Simulator custom WAF", "base_url": s.root, "mode": waf.ModeLive,
		"auth": auth, "scope": s.scopeBlock(binding), "timeout_ms": 2000, "max_attempts": 3, "max_ttl_seconds": 3600, "follow_redirects": false,
		"operations": map[string]any{
			"probe": map[string]any{"method": "GET", "path": "/api/v1/ping", "accept": []int{200}},
			"ban": map[string]any{
				"method": "POST", "path": "/api/v1/restrictions", "headers": key,
				"body": map[string]any{
					"address": "{ip}", "host": "{host}", "method": "{method}", "path": "{path}", "ttl_seconds": "{remaining_seconds}",
					"expires_at": "{expires_at}", "reason_code": "{reason_code}", "external_id": "{action_id}",
				},
				"accept": []int{201, 202}, "remote_id_pointer": "/data/id",
			},
			"status": map[string]any{
				"method": "GET", "path": "/api/v1/restrictions/{remote_id}", "accept": []int{200}, "state_pointer": "/data/state",
				"active": []string{"active"}, "removed": []string{"revoked", "expired"},
			},
			"unban": map[string]any{"method": "DELETE", "path": "/api/v1/restrictions/{remote_id}", "headers": key, "accept": []int{200, 202, 204}},
		},
	})
}

func (s *Sim) customREST(binding Binding) (*unit, error) {
	bearer := s.text("custom_rest-bearer", 24)
	oauth := s.text("custom_rest-oauth", 24)
	signing := s.text("custom_rest-hmac", 24)
	s.secret("sim-custom_rest", func() []byte { return []byte(bearer + "\n") })
	s.secret("sim-custom_rest-oauth", func() []byte { return []byte(oauth + "\n") })
	s.secret("sim-custom_rest-hmac", func() []byte { return []byte(signing + "\n") })
	main := customfake.New(s.now, customfake.WithBearer(bearer), customfake.WithPrefix(restBearerPath))
	tokens := customfake.New(s.now, customfake.WithOAuth(oauthClient, oauth), customfake.WithPrefix(restOAuthPath))
	signed := customfake.New(s.now, customfake.WithHMAC([]byte(signing), "X-Signature", "X-Timestamp"), customfake.WithPrefix(restHMACPath))
	handlers := map[string]http.Handler{restOAuthPath: tokens.Handler(), restHMACPath: signed.Handler()}
	fallback := main.Handler()
	made := &unit{
		entry: Entry{
			Settings: map[string]string{}, Endpoint: s.url(restBearerPath), Evidence: waf.EvidenceMembership,
			Template: s.restTemplate(binding, map[string]any{"type": "bearer", "secret_ref": ref("sim-custom_rest")}),
			Variants: map[string]Variant{
				"oauth2": {Endpoint: s.url(restOAuthPath), Template: s.restTemplate(binding, map[string]any{
					"type": "oauth2_client_credentials", "token_url": s.url(restOAuthPath + "/oauth/token"), "client_id": oauthClient, "client_secret_ref": ref("sim-custom_rest-oauth"),
				})},
				"hmac": {Endpoint: s.url(restHMACPath), Template: s.restTemplate(binding, map[string]any{
					"type": "hmac", "secret_ref": ref("sim-custom_rest-hmac"), "signature_header": "X-Signature", "timestamp_header": "X-Timestamp",
					"key_id": hmacKeyID, "key_id_header": "X-Key-Id",
				})},
			},
		},
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for prefix, handler := range handlers {
				if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
					handler.ServeHTTP(w, r)
					return
				}
			}
			fallback.ServeHTTP(w, r)
		}),
		members: func() []Member {
			out := []Member{}
			for _, server := range []*customfake.Server{main, tokens, signed} {
				for _, record := range server.Records() {
					if record.Address == "" || record.State == "revoked" || record.State == "expired" {
						continue
					}
					out = append(out, Member{Address: record.Address, Marker: record.ExternalID, RemoteRef: record.ID, Owner: string(waf.OwnerOurs)})
				}
			}
			return out
		},
		counts: func() (int, int) {
			return main.Writes() + tokens.Writes() + signed.Writes(), main.Calls() + tokens.Calls() + signed.Calls()
		},
		fail: func(status int, retry string) error {
			main.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			main.DropNextResponse()
			return nil
		},
		delay: func(delay Delay) error {
			if delay.Hold || delay.Release || delay.Seconds > 0 {
				return ErrUnsupported
			}
			main.SetAsync(delay.Polls)
			return nil
		},
		revoke: func() error {
			main.Revoke()
			return nil
		},
		restore: func() error {
			return ErrUnsupported
		},
		restart: func() error {
			main.Restart()
			tokens.Restart()
			signed.Restart()
			return nil
		},
	}
	return made, nil
}

func (s *Sim) customWebhook(binding Binding) (*unit, error) {
	key := s.text("custom_webhook-key", 32)
	s.secret("sim-custom_webhook", func() []byte { return []byte(key + "\n") })
	receiver := customfake.NewReceiver(s.now, []byte(key), customfake.WithReceiverPrefix("/custom_webhook"))
	made := &unit{
		entry: Entry{
			Settings: map[string]string{}, Endpoint: s.url("/custom_webhook"), Evidence: waf.EvidenceAccepted, Async: true,
			Template: encode(map[string]any{
				"version": 1, "connector": custom.ProviderWebhook, "name": "Simulator notification receiver", "url": s.url("/events"), "mode": waf.ModeLive,
				"signing": map[string]any{"scheme": "v1", "secret_ref": ref("sim-custom_webhook")}, "scope": s.scopeBlock(binding),
				"timeout_ms": 2000, "max_attempts": 3, "include_ip": true, "follow_redirects": false,
			}),
		},
		handler: receiver.Handler(),
		members: func() []Member {
			open := map[string]Member{}
			order := []string{}
			for _, event := range receiver.Events() {
				switch event.Type {
				case custom.EventStarted:
					if _, known := open[event.ActionID]; !known {
						order = append(order, event.ActionID)
					}
					open[event.ActionID] = Member{Address: event.IP, Marker: event.ActionID, RemoteRef: event.EventID, Owner: string(waf.OwnerOurs)}
				case custom.EventEnded:
					delete(open, event.ActionID)
				}
			}
			out := []Member{}
			for _, action := range order {
				if member, live := open[action]; live {
					out = append(out, member)
				}
			}
			return out
		},
		counts: func() (int, int) { return len(receiver.Events()), receiver.Calls() },
		fail: func(status int, retry string) error {
			receiver.FailNext(status, retry)
			return nil
		},
		drop: func() error {
			receiver.DropNextResponse()
			return nil
		},
	}
	return made, nil
}
