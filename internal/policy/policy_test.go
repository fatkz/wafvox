package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func intp(v int) *int       { return &v }
func int64p(v int64) *int64 { return &v }

func sample() *Bundle {
	return &Bundle{
		Format:      Format,
		Version:     "rev-17",
		Tenant:      "demo",
		Environment: "test",
		IssuedAt:    time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC),
		Site:        Site{ID: "shop", Hosts: []string{"shop.example.com"}, Origin: Origin{URL: "https://shop:8443", ServerName: "shop"}},
		Security:    Security{CRSVersion: CRSVersion, Paranoia: 1, AnomalyThreshold: 5},
		Routes: []Route{{
			ID: "search-v1", Method: "GET", Path: "/search", Mode: "enforce", AdditionalQuery: "reject",
			Query: []Param{
				{Name: "q", Type: "string", Required: true, MinLength: intp(1), MaxLength: intp(100), Deny: []string{"html_tag"}},
				{Name: "page", Type: "integer", Minimum: int64p(1), Maximum: int64p(100)},
			},
		}},
	}
}

func post(b *Bundle) *Route {
	b.Routes = append(b.Routes, Route{
		ID: "orders-create-v1", Method: "POST", Path: "/orders", Mode: "enforce", AdditionalQuery: "reject",
		Body: &Body{Kind: "json", MaxBytes: 4096, Required: true, Additional: "reject", Fields: []Param{{Name: "sku", Type: "string", Required: true}}},
	})
	return &b.Routes[len(b.Routes)-1]
}

func TestValidateAcceptsBodyRoutes(t *testing.T) {
	bundle := sample()
	route := post(bundle)
	route.Body.Fields = append(route.Body.Fields, Param{Name: "quantity", Type: "integer", Minimum: int64p(1), Maximum: int64p(10)}, Param{Name: "price", Type: "number", Minimum: int64p(0)}, Param{Name: "gift", Type: "boolean"})
	if err := bundle.Validate(); err != nil {
		t.Fatal(err)
	}
}

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return public, private
}

var scope = Scope{Tenant: "demo", Environment: "test", Site: "shop"}

func TestSignedBundleOpensWithMatchingKeyAndScope(t *testing.T) {
	public, private := keys(t)
	data, err := Sign(private, sample())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := Open(data, public, scope)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Version != "rev-17" || bundle.Routes[0].Query[1].Name != "page" || *bundle.Routes[0].Query[1].Maximum != 100 {
		t.Fatalf("unexpected bundle content: %+v", bundle)
	}
	again, err := Sign(private, sample())
	if err != nil || string(again) != string(data) {
		t.Fatal("the same content produced a different envelope")
	}
}

func TestOpenRejectsTamperedOrForeignBundles(t *testing.T) {
	public, private := keys(t)
	otherPublic, otherPrivate := keys(t)
	data, err := Sign(private, sample())
	if err != nil {
		t.Fatal(err)
	}
	var envelope Envelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.StdEncoding.DecodeString(envelope.Payload)
	changed := envelope
	changed.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), `"maximum":100`, `"maximum":999`, 1)))
	tampered, _ := json.Marshal(changed)
	if changed.Payload == envelope.Payload {
		t.Fatal("test content did not change")
	}
	foreign, _ := Sign(otherPrivate, sample())
	relabeled := envelope
	relabeled.KeyID = KeyID(otherPublic)
	relabeledData, _ := json.Marshal(relabeled)
	extra := strings.Replace(string(data), `{"alg"`, `{"x":1,"alg"`, 1)
	cases := map[string]struct {
		data   []byte
		key    ed25519.PublicKey
		scope  Scope
		reason string
	}{
		"tampered content":       {tampered, public, scope, "invalid bundle signature"},
		"foreign key":            {foreign, public, scope, "not signed with this key"},
		"key label":              {relabeledData, otherPublic, scope, "invalid bundle signature"},
		"other tenant":           {data, public, Scope{Tenant: "another", Environment: "test", Site: "shop"}, "does not belong to this agent's scope"},
		"other environment":      {data, public, Scope{Tenant: "demo", Environment: "staging", Site: "shop"}, "does not belong to this agent's scope"},
		"other site":             {data, public, Scope{Tenant: "demo", Environment: "test", Site: "blog"}, "does not belong to this agent's scope"},
		"unknown envelope field": {[]byte(extra), public, scope, "envelope could not be read"},
		"empty data":             {nil, public, scope, "empty"},
		"malformed key":          {data, public[:10], scope, "invalid verification key"},
	}
	for name, tc := range cases {
		bundle, err := Open(tc.data, tc.key, tc.scope)
		if err == nil || bundle != nil {
			t.Errorf("%s was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.reason) {
			t.Errorf("unexpected reason for %s: %v", name, err)
		}
	}
}

func TestOpenRejectsUnknownPayloadFields(t *testing.T) {
	public, private := keys(t)
	payload := []byte(`{"format":1,"version":"rev-1","surprise":true}`)
	envelope := Envelope{Alg: "ed25519", KeyID: KeyID(public), Payload: base64.StdEncoding.EncodeToString(payload), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, message(payload)))}
	data, _ := json.Marshal(envelope)
	if _, err := Open(data, public, scope); err == nil || !strings.Contains(err.Error(), "does not match the contract") {
		t.Fatalf("unknown field was accepted: %v", err)
	}
}

func TestSignatureIsBoundToPolicyDomain(t *testing.T) {
	public, private := keys(t)
	bundle := sample()
	payload, _ := json.Marshal(bundle)
	envelope := Envelope{Alg: "ed25519", KeyID: KeyID(public), Payload: base64.StdEncoding.EncodeToString(payload), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(private, payload))}
	data, _ := json.Marshal(envelope)
	if _, err := Open(data, public, scope); err == nil {
		t.Fatal("signature without a domain label was accepted")
	}
}

func TestValidateRejectsUnsafeBundles(t *testing.T) {
	mutations := map[string]func(*Bundle){
		"format":                      func(b *Bundle) { b.Format = 2 },
		"version":                     func(b *Bundle) { b.Version = "" },
		"tenant":                      func(b *Bundle) { b.Tenant = "Demo Org" },
		"issue time":                  func(b *Bundle) { b.IssuedAt = time.Time{} },
		"no hostname":                 func(b *Bundle) { b.Site.Hosts = nil },
		"hostname format":             func(b *Bundle) { b.Site.Hosts = []string{"shop.example.com:443"} },
		"origin with another scheme":  func(b *Bundle) { b.Site.Origin.URL = "ftp://shop:8080" },
		"origin with credentials":     func(b *Bundle) { b.Site.Origin.URL = "https://user:pw@shop:8443" },
		"origin with path":            func(b *Bundle) { b.Site.Origin.URL = "https://shop:8443/api" },
		"rule set version":            func(b *Bundle) { b.Security.CRSVersion = "4.0.0" },
		"paranoia":                    func(b *Bundle) { b.Security.Paranoia = 0 },
		"no routes":                   func(b *Bundle) { b.Routes = nil },
		"method":                      func(b *Bundle) { b.Routes[0].Method = "TRACE" },
		"path":                        func(b *Bundle) { b.Routes[0].Path = "/search/../admin" },
		"mode":                        func(b *Bundle) { b.Routes[0].Mode = "off" },
		"additional field policy":     func(b *Bundle) { b.Routes[0].AdditionalQuery = "" },
		"parameter type":              func(b *Bundle) { b.Routes[0].Query[0].Type = "object" },
		"reversed range":              func(b *Bundle) { b.Routes[0].Query[1].Minimum = int64p(200) },
		"string constraint on number": func(b *Bundle) { b.Routes[0].Query[1].MaxLength = intp(3) },
		"number range on string":      func(b *Bundle) { b.Routes[0].Query[0].Minimum = int64p(1) },
		"forbidden class":             func(b *Bundle) { b.Routes[0].Query[0].Deny = []string{"everything"} },
		"malformed pattern":           func(b *Bundle) { b.Routes[0].Query[0].Pattern = "([" },
		"duplicate parameter":         func(b *Bundle) { b.Routes[0].Query = append(b.Routes[0].Query, b.Routes[0].Query[0]) },
		"duplicate route":             func(b *Bundle) { b.Routes = append(b.Routes, b.Routes[0]) },
		"rule kind":                   func(b *Bundle) { b.Routes[0].Rules = []Rule{{ID: "x", Expr: "true", Kind: "other", Reason: "X_Y"}} },
		"security rule family": func(b *Bundle) {
			b.Routes[0].Rules = []Rule{{ID: "x", Expr: "true", Kind: "security", Reason: "X_Y", Severity: "HIGH"}}
		},
		"reason code": func(b *Bundle) {
			b.Routes[0].Rules = []Rule{{ID: "x", Expr: "true", Kind: "validation", Reason: "lowercase"}}
		},
	}
	for name, mutate := range mutations {
		bundle := sample()
		mutate(bundle)
		if err := bundle.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := sample().Validate(); err != nil {
		t.Fatalf("valid bundle was rejected: %v", err)
	}
	plain := sample()
	plain.Site.Origin.URL = "http://shop:8080"
	if err := plain.Validate(); err != nil {
		t.Fatalf("a bundle of a site with a plain http origin was rejected, so such a site could never publish a policy: %v", err)
	}
}

func TestKeyEncodingRoundTrips(t *testing.T) {
	public, private := keys(t)
	decodedPublic, err := DecodePublicKey(EncodePublicKey(public))
	if err != nil || !decodedPublic.Equal(public) {
		t.Fatal("verification key did not round-trip")
	}
	decodedPrivate, err := DecodePrivateKey(EncodePrivateKey(private))
	if err != nil || !decodedPrivate.Equal(private) {
		t.Fatal("signing key did not round-trip")
	}
	if _, err := DecodePublicKey([]byte("short")); err == nil {
		t.Fatal("malformed key was accepted")
	}
}

func TestResponseFieldListIsValidated(t *testing.T) {
	valid := func() *Bundle {
		b := sample()
		b.Routes[0].Response = &Response{Fields: []string{"query", "items[].id", "meta.total"}}
		return b
	}
	if err := valid().Validate(); err != nil {
		t.Fatalf("valid response definition was rejected: %v", err)
	}
	for name, fields := range map[string][]string{
		"empty list":     {},
		"empty path":     {""},
		"duplicate":      {"query", "query"},
		"invalid format": {"items[0].id"},
		"trailing dot":   {"items."},
	} {
		b := valid()
		b.Routes[0].Response.Fields = fields
		if err := b.Validate(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	many := valid()
	many.Routes[0].Response.Fields = nil
	for i := range 257 {
		many.Routes[0].Response.Fields = append(many.Routes[0].Response.Fields, "field"+string(rune('a'+i%26))+string(rune('a'+i/26)))
	}
	if err := many.Validate(); err == nil {
		t.Error("257 fields were accepted")
	}
}
