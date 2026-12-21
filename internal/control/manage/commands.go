package manage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/waf"
)

const (
	maxResultSize   = 256 << 10
	maxResults      = 10
	maxSyncBody     = maxResults*maxResultSize + core.MaxJSONBody
	maxSyncWait     = 25
	maxSyncCommands = 10
	maxWalkDepth    = 32

	commandQueued    = "queued"
	commandDelivered = "delivered"
	commandDone      = "done"
	commandFailed    = "failed"
	commandExpired   = "expired"

	codeTimeout     = "AGENT_TIMEOUT"
	codeUnavailable = "AGENT_UNAVAILABLE"
	codeInvalid     = "AGENT_RESULT_INVALID"
	codeFailed      = "AGENT_FAILED"
	codeTooLarge    = "RESULT_TOO_LARGE"
	codeBadResult   = "RESULT_INVALID"
	redelivered     = "REDELIVERED"
)

var masked = waf.Mask(map[string]string{"cookie": "-"})["cookie"]

type command struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload"`
	ExpiresAt string          `json:"expires_at"`
}

type refusal struct {
	ID   string `json:"id"`
	Code string `json:"code"`
}

type batch struct {
	Commands []command `json:"commands"`
	Rejected []refusal `json:"rejected,omitempty"`
}

type outcome struct {
	ID     string          `json:"id"`
	OK     *bool           `json:"ok"`
	Code   string          `json:"code"`
	Result json.RawMessage `json:"result"`
}

func (s *service) enqueue(ctx context.Context, tx pgx.Tx, actor *core.Actor, siteID, author, kind string, payload any) (string, error) {
	now := s.app.Now()
	connected := false
	err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.agents g WHERE g.site_id = $1 AND g.status = 'active' AND g.last_seen_at > $2)", siteID, now.Add(-connectedWindow)).Scan(&connected)
	if err != nil {
		return "", err
	}
	if !connected {
		return "", reject(http.StatusServiceUnavailable, codeUnavailable)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	id := ""
	err = tx.QueryRow(ctx, "INSERT INTO waf.agent_commands (org_id, site_id, kind, payload, created_by, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text",
		actor.OrgID, siteID, kind, encoded, author, now, now.Add(s.wait+commandGrace)).Scan(&id)
	return id, err
}

func (s *service) settle(ctx context.Context, org, id string, force bool) (string, []byte, string, error) {
	var state, code string
	var result []byte
	err := s.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		var expires time.Time
		var delivered *time.Time
		err := tx.QueryRow(ctx, "SELECT c.state, c.result, c.error_code, c.expires_at, c.delivered_at FROM waf.agent_commands c WHERE c.id = $1 FOR UPDATE", id).Scan(&state, &result, &code, &expires, &delivered)
		if err != nil {
			return err
		}
		if state != commandQueued && state != commandDelivered {
			return nil
		}
		now := s.app.Now()
		switch {
		case force || !expires.After(now):
			state = commandExpired
			_, err = tx.Exec(ctx, "UPDATE waf.agent_commands SET state = 'expired', finished_at = $2 WHERE id = $1", id, now)
		case state == commandDelivered && delivered != nil && !delivered.After(now.Add(-deliveryTimeout)) && code == redelivered:
			state, code = commandFailed, codeTimeout
			_, err = tx.Exec(ctx, "UPDATE waf.agent_commands SET state = 'failed', error_code = $3, finished_at = $2 WHERE id = $1", id, now, codeTimeout)
		case state == commandDelivered && delivered != nil && !delivered.After(now.Add(-deliveryTimeout)):
			state = commandQueued
			_, err = tx.Exec(ctx, "UPDATE waf.agent_commands SET state = 'queued', error_code = $2, agent_id = NULL, delivered_at = NULL WHERE id = $1", id, redelivered)
		}
		return err
	})
	return state, result, code, err
}

func (s *service) await(ctx context.Context, org, id string) (json.RawMessage, error) {
	begun := s.app.Now()
	deadline := time.NewTimer(s.wait)
	defer deadline.Stop()
	tick := time.NewTicker(s.poll)
	defer tick.Stop()
	store := context.WithoutCancel(ctx)
	for {
		force := false
		select {
		case <-ctx.Done():
			force = true
		case <-deadline.C:
			force = true
		case <-tick.C:
			force = s.app.Now().Sub(begun) >= s.wait
		}
		state, result, code, err := s.settle(store, org, id, force)
		if err != nil {
			return nil, err
		}
		switch state {
		case commandDone:
			if len(result) == 0 {
				return json.RawMessage("{}"), nil
			}
			return result, nil
		case commandExpired:
			return nil, reject(http.StatusGatewayTimeout, codeTimeout)
		case commandFailed:
			if code == codeTimeout {
				return nil, reject(http.StatusGatewayTimeout, codeTimeout)
			}
			if !machineCode.MatchString(code) {
				code = codeFailed
			}
			return nil, reject(http.StatusBadGateway, code)
		}
	}
}

func parse(raw json.RawMessage, into any) error {
	if err := json.Unmarshal(raw, into); err != nil {
		return reject(http.StatusBadGateway, codeInvalid)
	}
	return nil
}

func mask(value any, depth int) {
	if depth > maxWalkDepth {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			headers, isObject := item.(map[string]any)
			if isObject && strings.EqualFold(key, "headers") {
				for name, header := range headers {
					text, isText := header.(string)
					hidden := waf.Mask(map[string]string{name: text})[name]
					switch {
					case !isText && secretLike(name), isText && hidden == text && worded(name) && !strings.Contains(text, masked):
						headers[name] = masked
					case isText:
						headers[name] = hidden
					}
				}
				continue
			}
			mask(item, depth+1)
		}
	case []any:
		for _, item := range typed {
			mask(item, depth+1)
		}
	}
}

func sanitize(raw json.RawMessage) ([]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return []byte("{}"), true
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, false
	}
	object, isObject := decoded.(map[string]any)
	if !isObject {
		return nil, false
	}
	mask(object, 0)
	encoded, err := json.Marshal(object)
	return encoded, err == nil
}

func decodeSync(w http.ResponseWriter, r *http.Request, into any) bool {
	media := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])
	if !strings.EqualFold(media, "application/json") {
		core.Fail(w, http.StatusUnsupportedMediaType, "CONTENT_TYPE_INVALID")
		return false
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxSyncBody+1))
	if err != nil || len(data) > maxSyncBody {
		core.Fail(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if !utf8.Valid(data) || decoder.Decode(into) != nil || decoder.More() {
		core.Fail(w, http.StatusBadRequest, "JSON_INVALID")
		return false
	}
	return true
}

func (s *service) record(ctx context.Context, tx pgx.Tx, identity *core.AgentIdentity, item outcome, now time.Time) (string, error) {
	state, code := commandDone, ""
	var result []byte
	switch {
	case !*item.OK:
		state, code = commandFailed, item.Code
		if !machineCode.MatchString(code) || code == redelivered {
			code = codeFailed
		}
	case len(item.Result) > maxResultSize:
		state, code = commandFailed, codeTooLarge
	default:
		clean, valid := sanitize(item.Result)
		if !valid {
			state, code = commandFailed, codeBadResult
		}
		result = clean
	}
	refused := ""
	if *item.OK && state == commandFailed {
		refused = code
	}
	if !core.UUID.MatchString(item.ID) {
		return refused, nil
	}
	if _, err := tx.Exec(ctx, "UPDATE waf.agent_commands SET state = 'expired', finished_at = $4 WHERE id = $1 AND site_id = $2 AND agent_id = $3 AND state = 'delivered' AND expires_at <= $4",
		item.ID, identity.SiteID, identity.AgentID, now); err != nil {
		return refused, err
	}
	_, err := tx.Exec(ctx, "UPDATE waf.agent_commands SET state = $5, result = $6, error_code = $7, finished_at = $4 WHERE id = $1 AND site_id = $2 AND agent_id = $3 AND state = 'delivered'",
		item.ID, identity.SiteID, identity.AgentID, now, state, result, code)
	return refused, err
}

const claimQuery = `WITH picked AS MATERIALIZED (
		SELECT q.id FROM waf.agent_commands q WHERE q.site_id = $1 AND q.state = 'queued' AND q.expires_at > $3
		ORDER BY q.created_at, q.id LIMIT $4 FOR UPDATE SKIP LOCKED)
	UPDATE waf.agent_commands c SET state = 'delivered', agent_id = $2, delivered_at = $3
	FROM picked WHERE c.id = picked.id
	RETURNING c.id::text, c.kind, c.payload, c.expires_at, c.created_at`

func (s *service) claim(ctx context.Context, tx pgx.Tx, identity *core.AgentIdentity, limit int) ([]command, error) {
	now := s.app.Now()
	if _, err := tx.Exec(ctx, "UPDATE waf.agent_commands SET state = 'expired', finished_at = $2 WHERE site_id = $1 AND state = 'queued' AND expires_at <= $2", identity.SiteID, now); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, claimQuery, identity.SiteID, identity.AgentID, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type claimed struct {
		command
		created time.Time
	}
	var found []claimed
	for rows.Next() {
		var item claimed
		var payload []byte
		var expires time.Time
		if err := rows.Scan(&item.ID, &item.Kind, &payload, &expires, &item.created); err != nil {
			return nil, err
		}
		item.Payload, item.ExpiresAt = payload, stamp(expires)
		found = append(found, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].created.Equal(found[j].created) {
			return found[i].ID < found[j].ID
		}
		return found[i].created.Before(found[j].created)
	})
	out := make([]command, 0, len(found))
	for _, item := range found {
		out = append(out, item.command)
	}
	return out, nil
}

func (s *service) sync(w http.ResponseWriter, r *http.Request, identity *core.AgentIdentity) {
	var in struct {
		Results     []outcome `json:"results"`
		WaitSeconds *int      `json:"wait_seconds"`
		Max         *int      `json:"max"`
	}
	if !decodeSync(w, r, &in) {
		return
	}
	wait, limit := 0, maxSyncCommands
	if in.WaitSeconds != nil {
		wait = *in.WaitSeconds
	}
	if in.Max != nil {
		limit = *in.Max
	}
	if wait < 0 || wait > maxSyncWait {
		core.Fail(w, http.StatusBadRequest, "WAIT_INVALID")
		return
	}
	if limit < 1 || limit > maxSyncCommands {
		core.Fail(w, http.StatusBadRequest, "MAX_INVALID")
		return
	}
	if len(in.Results) > maxResults {
		core.Fail(w, http.StatusBadRequest, "RESULTS_INVALID")
		return
	}
	for _, item := range in.Results {
		if item.OK == nil {
			core.Fail(w, http.StatusBadRequest, "RESULT_INVALID")
			return
		}
	}
	ctx := r.Context()
	out := batch{Commands: []command{}}
	err := s.app.AsAgent(ctx, identity, func(tx pgx.Tx) error {
		now := s.app.Now()
		tag, err := tx.Exec(ctx, "UPDATE waf.agents SET last_seen_at = $1 WHERE id = $2 AND site_id = $3 AND status = 'active'", now, identity.AgentID, identity.SiteID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return reject(http.StatusForbidden, "AGENT_CERTIFICATE_REJECTED")
		}
		for _, item := range in.Results {
			refused, err := s.record(ctx, tx, identity, item, now)
			if err != nil {
				return err
			}
			if refused != "" {
				out.Rejected = append(out.Rejected, refusal{ID: item.ID, Code: refused})
			}
		}
		found, err := s.claim(ctx, tx, identity, limit)
		out.Commands = append(out.Commands, found...)
		return err
	})
	if failed(w, err) {
		return
	}
	if len(out.Commands) == 0 && wait > 0 {
		found, err := s.linger(ctx, identity, limit, time.Duration(wait)*time.Second)
		if failed(w, err) {
			return
		}
		out.Commands = append(out.Commands, found...)
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *service) linger(ctx context.Context, identity *core.AgentIdentity, limit int, wait time.Duration) ([]command, error) {
	begun := s.app.Now()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(s.poll)
	defer tick.Stop()
	for {
		last := false
		select {
		case <-ctx.Done():
			return nil, nil
		case <-deadline.C:
			last = true
		case <-tick.C:
			last = s.app.Now().Sub(begun) >= wait
		}
		var found []command
		err := s.app.AsAgent(ctx, identity, func(tx pgx.Tx) error {
			var err error
			found, err = s.claim(ctx, tx, identity, limit)
			return err
		})
		if errors.Is(err, context.Canceled) {
			return nil, nil
		}
		if err != nil || len(found) > 0 || last {
			return found, err
		}
	}
}
