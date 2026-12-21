package custom

import (
	"bytes"
	"sort"
	"strings"
)

const (
	ChangeAdded   = "added"
	ChangeRemoved = "removed"
	ChangeChanged = "changed"
)

type Change struct {
	Pointer string `json:"pointer"`
	Kind    string `json:"kind"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
}

type Exporter interface {
	Export() ([]byte, error)
}

func (v Value) export() any {
	switch v.kind {
	case kindVariable:
		return "{" + v.variable + "}"
	case kindObject:
		out := make(map[string]any, len(v.fields))
		for key, field := range v.fields {
			out[key] = field.export()
		}
		return out
	}
	return v.literal
}

func (a Auth) export() ordered {
	out := ordered{{"type", a.Type}}
	switch a.Type {
	case "bearer":
		out = append(out, pair{"secret_ref", a.SecretRef})
	case "api_key_header":
		out = append(out, pair{"header", a.Header}, pair{"secret_ref", a.SecretRef})
	case "mtls":
		out = append(out, pair{"cert_ref", a.CertRef}, pair{"key_ref", a.KeyRef})
	case "oauth2_client_credentials":
		out = append(out, pair{"token_url", a.TokenURL}, pair{"client_id", a.ClientID}, pair{"client_secret_ref", a.ClientSecretRef})
		if a.Scope != "" {
			out = append(out, pair{"scope", a.Scope})
		}
	case "hmac":
		out = append(out, pair{"secret_ref", a.SecretRef}, pair{"signature_header", a.SignatureHeader}, pair{"timestamp_header", a.TimestampHeader})
		if a.KeyIDHeader != "" {
			out = append(out, pair{"key_id", a.KeyID}, pair{"key_id_header", a.KeyIDHeader})
		}
	}
	return out
}

func (o Operation) export() ordered {
	path := o.Path
	if o.RemoteID {
		path += "/{remote_id}"
	}
	out := ordered{{"method", o.Method}, {"path", path}}
	if len(o.Headers) > 0 {
		headers := make(map[string]any, len(o.Headers))
		for name, value := range o.Headers {
			headers[name] = value.export()
		}
		out = append(out, pair{"headers", headers})
	}
	if o.Body != nil {
		out = append(out, pair{"body", o.Body.export()})
	}
	out = append(out, pair{"accept", o.Accept})
	if o.RemoteIDPointer != "" {
		out = append(out, pair{"remote_id_pointer", o.RemoteIDPointer})
	}
	if o.StatePointer != "" {
		out = append(out, pair{"state_pointer", o.StatePointer}, pair{"active", o.Active}, pair{"removed", o.Removed})
	}
	if o.AbsentOn404 {
		out = append(out, pair{"absent_on_404", true})
	}
	return out
}

func (t *Template) Export() ([]byte, error) {
	operations := ordered{{"ban", t.Ban.export()}, {"status", t.Status.export()}, {"unban", t.Unban.export()}}
	if t.Probe != nil {
		operations = append(operations, pair{"probe", t.Probe.export()})
	}
	return canonical(ordered{
		{"version", t.Version},
		{"connector", ProviderREST},
		{"name", t.Name},
		{"base_url", t.BaseURL},
		{"mode", t.Mode},
		{"auth", t.Auth.export()},
		{"scope", ordered{{"environment", t.Scope.Environment}, {"host", t.Scope.Host}, {"method", t.Scope.Method}, {"path", t.Scope.Path}}},
		{"timeout_ms", t.TimeoutMS},
		{"max_attempts", t.MaxAttempts},
		{"max_ttl_seconds", t.MaxTTLSeconds},
		{"follow_redirects", false},
		{"operations", operations},
	})
}

func (t *WebhookTemplate) Export() ([]byte, error) {
	return canonical(ordered{
		{"version", t.Version},
		{"connector", ProviderWebhook},
		{"name", t.Name},
		{"url", t.URL},
		{"mode", t.Mode},
		{"signing", ordered{{"scheme", "v1"}, {"secret_ref", t.SecretRef}}},
		{"scope", ordered{{"environment", t.Scope.Environment}, {"host", t.Scope.Host}, {"method", t.Scope.Method}, {"path", t.Scope.Path}}},
		{"timeout_ms", t.TimeoutMS},
		{"max_attempts", t.MaxAttempts},
		{"include_ip", t.IncludeIP},
		{"follow_redirects", false},
	})
}

func Diff(before, after Exporter) ([]Change, error) {
	left, err := tree(before)
	if err != nil {
		return nil, err
	}
	right, err := tree(after)
	if err != nil {
		return nil, err
	}
	changes := []Change{}
	if err := compare("", left, right, &changes); err != nil {
		return nil, err
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Pointer < changes[j].Pointer })
	return changes, nil
}

func tree(source Exporter) (any, error) {
	data, err := source.Export()
	if err != nil {
		return nil, err
	}
	value, pointer, err := decodeStrict(data, templateDepth)
	if err != nil {
		return nil, invalid(pointer, err.Error())
	}
	return value, nil
}

func escape(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}

func compare(pointer string, before, after any, changes *[]Change) error {
	left, leftObject := before.(map[string]any)
	right, rightObject := after.(map[string]any)
	if !leftObject || !rightObject {
		old, err := marshal(before)
		if err != nil {
			return err
		}
		current, err := marshal(after)
		if err != nil {
			return err
		}
		if !bytes.Equal(old, current) {
			*changes = append(*changes, Change{Pointer: pointer, Kind: ChangeChanged, Before: string(old), After: string(current)})
		}
		return nil
	}
	for key, value := range left {
		at := pointer + "/" + escape(key)
		other, present := right[key]
		if !present {
			old, err := marshal(value)
			if err != nil {
				return err
			}
			*changes = append(*changes, Change{Pointer: at, Kind: ChangeRemoved, Before: string(old)})
			continue
		}
		if err := compare(at, value, other, changes); err != nil {
			return err
		}
	}
	for key, value := range right {
		if _, present := left[key]; present {
			continue
		}
		current, err := marshal(value)
		if err != nil {
			return err
		}
		*changes = append(*changes, Change{Pointer: pointer + "/" + escape(key), Kind: ChangeAdded, After: string(current)})
	}
	return nil
}
