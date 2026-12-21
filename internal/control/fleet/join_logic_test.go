package fleet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/enroll"
	"wafcore/internal/localpki"
)

type fakeEntry struct {
	hash     []byte
	expires  time.Time
	revoked  bool
	limit    int
	uses     int
	refusals int
}

type fakeJoinStore struct {
	mu      sync.Mutex
	entries map[string]*fakeEntry
	buckets map[string]int
	lookups int
	claims  int
	agents  int
	broken  error
}

func (f *fakeJoinStore) attempt(_ context.Context, bucket string, _ time.Duration, limit int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.buckets[bucket] >= limit {
		return false, nil
	}
	f.buckets[bucket]++
	return true, nil
}

func (f *fakeJoinStore) secret(_ context.Context, selector string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if f.broken != nil {
		return nil, f.broken
	}
	if entry := f.entries[selector]; entry != nil {
		return entry.hash, nil
	}
	return nil, nil
}

func (f *fakeJoinStore) claim(_ context.Context, in joinClaim, issue func(agentID string) (*enroll.Issued, error)) (*credential, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims++
	entry := f.entries[in.selector]
	if entry == nil || !bytes.Equal(entry.hash, in.hash) {
		return nil, nil
	}
	if entry.revoked || !entry.expires.After(in.now) || entry.limit > 0 && entry.uses >= entry.limit {
		entry.refusals++
		return nil, nil
	}
	agentID := fmt.Sprintf("0f0e0d0c-0b0a-4908-8706-%012d", f.agents+1)
	issued, err := issue(agentID)
	if err != nil {
		return nil, err
	}
	f.agents++
	entry.uses++
	out := &credential{AgentID: agentID, OrganizationID: "org-1", SiteID: "site-1", EnvironmentID: "env-1", Hostname: "shop.example.com"}
	out.attach(issued)
	return out, nil
}

type joinKit struct {
	t     *testing.T
	api   *api
	store *fakeJoinStore
	now   time.Time
	hosts int
}

func joinHarness(t *testing.T) *joinKit {
	t.Helper()
	k := &joinKit{t: t, now: time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC), store: &fakeJoinStore{entries: map[string]*fakeEntry{}, buckets: map[string]int{}}}
	ca, err := localpki.NewAuthority("Test Agent Authority", k.now)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := enroll.NewIssuer(ca, 0)
	if err != nil {
		t.Fatal(err)
	}
	k.api = &api{app: &core.App{Now: func() time.Time { return k.now }}, deps: Deps{Issuer: issuer}, demo: map[string]bool{}, join: k.store}
	return k
}

func (k *joinKit) issue(expires time.Duration, revoked bool, limit, uses int) enroll.JoinToken {
	k.t.Helper()
	made, err := enroll.NewJoinToken()
	if err != nil || made.Selector == "" {
		k.t.Fatalf("no join value was generated: %v", err)
	}
	k.store.entries[made.Selector] = &fakeEntry{hash: made.Hash, expires: k.now.Add(expires), revoked: revoked, limit: limit, uses: uses}
	return made
}

func (k *joinKit) remote() string {
	k.hosts++
	return fmt.Sprintf("198.51.%d.%d:40000", 100+k.hosts/250, 1+k.hosts%250)
}

func requestPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "setup"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func (k *joinKit) send(remote string, body any) *httptest.ResponseRecorder {
	k.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		k.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/agent/v1/join", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	k.api.joinAgent(rec, req)
	return rec
}

func (k *joinKit) join(remote, presented string) *httptest.ResponseRecorder {
	return k.send(remote, map[string]string{"token": presented, "csr": requestPEM(k.t), "name": "edge", "version": "1.4.0"})
}

func problemCode(rec *httptest.ResponseRecorder) string {
	var body struct {
		Code string `json:"code"`
	}
	json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Code
}

var requestIDField = regexp.MustCompile(`"request_id":"[^"]*"`)

func shape(rec *httptest.ResponseRecorder) string {
	names := []string{}
	for name := range rec.Header() {
		if name != "X-Request-Id" {
			names = append(names, name+"="+rec.Header().Get(name))
		}
	}
	return fmt.Sprintf("%d %s %d", rec.Code, requestIDField.ReplaceAllString(rec.Body.String(), `"request_id":""`), len(names))
}

func TestJoinIssuesAnOrdinaryCredentialForAUsableToken(t *testing.T) {
	k := joinHarness(t)
	good := k.issue(time.Hour, false, 2, 0)
	rec := k.join(k.remote(), "  "+good.Text+"\n")
	if rec.Code != http.StatusCreated {
		t.Fatalf("join with a usable value: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		AgentID     string `json:"agent_id"`
		SiteID      string `json:"site_id"`
		Certificate string `json:"certificate"`
		Chain       string `json:"chain"`
		NotAfter    string `json:"not_after"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(out.Certificate))
	if block == nil {
		t.Fatalf("no certificate in the response: %s", rec.Body.String())
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.Subject.CommonName != out.AgentID || !cert.NotAfter.Equal(k.now.Add(enroll.DefaultTTL)) || out.NotAfter != k.now.Add(enroll.DefaultTTL).Format(time.RFC3339) || out.SiteID != "site-1" || out.Chain == "" {
		t.Fatalf("the credential is not an ordinary agent certificate: %v %+v", err, out)
	}
	if strings.Contains(rec.Body.String(), good.Text) || strings.Contains(rec.Body.String(), good.Selector) {
		t.Fatal("the response repeats the presented value")
	}
	if entry := k.store.entries[good.Selector]; entry.uses != 1 || entry.refusals != 0 {
		t.Fatalf("use counter: %+v", entry)
	}
	if second := k.join(k.remote(), good.Text); second.Code != http.StatusCreated {
		t.Fatalf("second use within the limit: %d", second.Code)
	}
	if third := k.join(k.remote(), good.Text); third.Code != http.StatusForbidden || problemCode(third) != "ENROLLMENT_REJECTED" || k.store.entries[good.Selector].refusals != 1 {
		t.Fatalf("third use beyond the limit: %d %s", third.Code, third.Body.String())
	}
}

func TestJoinRefusalsCannotBeToldApart(t *testing.T) {
	k := joinHarness(t)
	valid := k.issue(time.Hour, false, 0, 0)
	stranger, err := enroll.NewJoinToken()
	if err != nil {
		t.Fatal(err)
	}
	forged := valid.Text[:22] + strings.Repeat("0", 64)
	cases := []struct {
		name      string
		presented string
		claimed   bool
	}{
		{"unknown selector", stranger.Text, false},
		{"known selector with another secret", forged, false},
		{"expired", k.issue(-time.Second, false, 0, 0).Text, true},
		{"expires at this instant", k.issue(0, false, 0, 0).Text, true},
		{"revoked", k.issue(time.Hour, true, 0, 0).Text, true},
		{"exhausted", k.issue(time.Hour, false, 3, 3).Text, true},
	}
	first := ""
	for _, tc := range cases {
		before := k.store.claims
		rec := k.join(k.remote(), tc.presented)
		if rec.Code != http.StatusForbidden || problemCode(rec) != "ENROLLMENT_REJECTED" {
			t.Fatalf("%s: %d %s", tc.name, rec.Code, rec.Body.String())
		}
		if got := shape(rec); first == "" {
			first = got
		} else if got != first {
			t.Fatalf("%s can be told apart from the first refusal:\n%s\n%s", tc.name, got, first)
		}
		if claimed := k.store.claims != before; claimed != tc.claimed {
			t.Fatalf("%s: the claim step ran %v, expected %v", tc.name, claimed, tc.claimed)
		}
		if strings.Contains(rec.Body.String(), tc.presented[5:21]) {
			t.Fatalf("%s: the refusal repeats the selector", tc.name)
		}
	}
	if k.store.agents != 0 {
		t.Fatalf("a refused value created %d agents", k.store.agents)
	}
	if rec := k.join(k.remote(), valid.Text); rec.Code != http.StatusCreated {
		t.Fatalf("the usable value was affected by the refusals: %d %s", rec.Code, rec.Body.String())
	}
}

func TestJoinIsRateLimitedPerAddressAndPerToken(t *testing.T) {
	k := joinHarness(t)
	stranger, err := enroll.NewJoinToken()
	if err != nil || stranger.Text == "" {
		t.Fatalf("no join value was generated: %v", err)
	}
	address := k.remote()
	for attempt := range joinAddressLimit {
		other, _ := enroll.NewJoinToken()
		if rec := k.join(address, other.Text); rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d from one address: %d %s", attempt+1, rec.Code, rec.Body.String())
		}
	}
	limited := k.join(address, stranger.Text)
	if limited.Code != http.StatusTooManyRequests || problemCode(limited) != "ENROLL_RATE_LIMITED" || limited.Header().Get("Retry-After") == "" {
		t.Fatalf("attempt beyond the address limit: %d %s", limited.Code, limited.Body.String())
	}
	lookups := k.store.lookups
	if rec := k.join(address, stranger.Text); rec.Code != http.StatusTooManyRequests || k.store.lookups != lookups {
		t.Fatalf("a limited address still reached the lookup: %d", rec.Code)
	}
	target := k.issue(time.Hour, true, 0, 0)
	for attempt := range joinTokenLimit {
		if rec := k.join(k.remote(), target.Text); rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d on one value: %d %s", attempt+1, rec.Code, rec.Body.String())
		}
	}
	lookups = k.store.lookups
	if rec := k.join(k.remote(), target.Text); rec.Code != http.StatusTooManyRequests || problemCode(rec) != "ENROLL_RATE_LIMITED" || k.store.lookups != lookups {
		t.Fatalf("attempt beyond the per-value limit from a fresh address: %d %s", rec.Code, rec.Body.String())
	}
	if rec := k.join(k.remote(), stranger.Text); rec.Code != http.StatusForbidden {
		t.Fatalf("another value from a fresh address was limited too: %d", rec.Code)
	}
	for bucket := range k.store.buckets {
		if strings.Contains(bucket, target.Text[22:]) || strings.Contains(bucket, stranger.Text[22:]) {
			t.Fatalf("a rate limit key contains the secret part: %s", bucket[:20])
		}
	}
}

func TestJoinValidatesInputBeforeTouchingTheToken(t *testing.T) {
	k := joinHarness(t)
	good := k.issue(time.Hour, false, 1, 0)
	request := requestPEM(t)
	code := strings.Join([]string{"ABCDE", "FGHJK", "MNPQR", "STVWX"}, "-")
	cases := map[string]struct {
		body any
		code string
	}{
		"missing value":       {map[string]string{"csr": request, "name": "edge", "version": "1"}, "TOKEN_INVALID"},
		"enrollment code":     {map[string]string{"token": code, "csr": request, "name": "edge", "version": "1"}, "TOKEN_INVALID"},
		"overly long value":   {map[string]string{"token": good.Text + strings.Repeat("0", 60), "csr": request, "name": "edge", "version": "1"}, "TOKEN_INVALID"},
		"upper case value":    {map[string]string{"token": strings.ToUpper(good.Text), "csr": request, "name": "edge", "version": "1"}, "TOKEN_INVALID"},
		"missing name":        {map[string]string{"token": good.Text, "csr": request, "version": "1"}, "NAME_INVALID"},
		"name with line feed": {map[string]string{"token": good.Text, "csr": request, "name": "edge\n1", "version": "1"}, "NAME_INVALID"},
		"long version":        {map[string]string{"token": good.Text, "csr": request, "name": "edge", "version": strings.Repeat("1", 61)}, "VERSION_INVALID"},
		"missing request":     {map[string]string{"token": good.Text, "name": "edge", "version": "1"}, "CSR_INVALID"},
		"code field":          {map[string]string{"token": good.Text, "code": "ABCDE", "csr": request, "name": "edge", "version": "1"}, "JSON_INVALID"},
		"organization field":  {map[string]string{"token": good.Text, "csr": request, "name": "edge", "version": "1", "organization_id": "x"}, "JSON_INVALID"},
	}
	for name, tc := range cases {
		if rec := k.send(k.remote(), tc.body); rec.Code != http.StatusBadRequest || problemCode(rec) != tc.code {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if k.store.lookups != 0 || k.store.claims != 0 {
		t.Fatalf("invalid input reached the store: lookups %d, claims %d", k.store.lookups, k.store.claims)
	}
	broken := k.send(k.remote(), map[string]string{"token": good.Text, "csr": "not a certificate request", "name": "edge", "version": "1"})
	if broken.Code != http.StatusBadRequest || problemCode(broken) != "CSR_INVALID" {
		t.Fatalf("invalid request with a usable value: %d %s", broken.Code, broken.Body.String())
	}
	if entry := k.store.entries[good.Selector]; entry.uses != 0 || k.store.agents != 0 {
		t.Fatalf("an invalid certificate request spent a use: %+v", entry)
	}
	if rec := k.join(k.remote(), good.Text); rec.Code != http.StatusCreated {
		t.Fatalf("the single use was lost: %d %s", rec.Code, rec.Body.String())
	}
}

func TestJoinUnavailableStatesAreNotRefusals(t *testing.T) {
	k := joinHarness(t)
	good := k.issue(time.Hour, false, 0, 0)
	k.store.broken = errors.New("database is unreachable")
	if rec := k.join(k.remote(), good.Text); rec.Code != http.StatusServiceUnavailable || problemCode(rec) != "STORE_UNAVAILABLE" {
		t.Fatalf("store failure: %d %s", rec.Code, rec.Body.String())
	}
	k.store.broken = nil
	k.api.deps.Issuer = nil
	before := len(k.store.buckets)
	if rec := k.join(k.remote(), good.Text); rec.Code != http.StatusServiceUnavailable || problemCode(rec) != "ENROLLMENT_UNAVAILABLE" || len(k.store.buckets) != before || k.store.agents != 0 {
		t.Fatalf("join without an issuer: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRetentionSetting(t *testing.T) {
	if DefaultRetention != 7*24*time.Hour {
		t.Fatalf("documented default changed: %s", DefaultRetention)
	}
	for text, want := range map[string]time.Duration{"": DefaultRetention, "off": 0, "24h": 24 * time.Hour, "240h": 240 * time.Hour, "14d": 14 * 24 * time.Hour, " 30d ": 30 * 24 * time.Hour, "365d": 365 * 24 * time.Hour} {
		if got, err := ParseRetention(text); err != nil || got != want {
			t.Errorf("%q: %v %v", text, got, err)
		}
	}
	for _, text := range []string{"23h", "1h", "0", "366d", "-7d", "week", "7", "1.5d", "0d"} {
		if got, err := ParseRetention(text); err == nil {
			t.Errorf("%q was accepted as %s", text, got)
		}
	}
}
