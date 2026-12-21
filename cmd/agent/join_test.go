package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/buildinfo"
)

func joinSample(fill string) string {
	return "wafj_" + strings.Repeat(fill, 8) + "_" + strings.Repeat(fill, 32)
}

func madeIdentity(t *testing.T, agentID string, notAfter time.Time) *agentlink.Identity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: agentID}, NotBefore: notAfter.Add(-30 * 24 * time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &agentlink.Identity{AgentID: agentID, OrganizationID: "org-1", SiteID: "site-1", EnvironmentID: "env-1", Hostname: "shop.example.com", NotAfter: notAfter,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})}
}

type fakeJoin struct {
	presented []string
	names     []string
	versions  []string
	result    *agentlink.Identity
	err       error
}

func (f *fakeJoin) join(_ context.Context, presented, name, version string) (*agentlink.Identity, error) {
	f.presented, f.names, f.versions = append(f.presented, presented), append(f.names, name), append(f.versions, version)
	if f.err != nil {
		return nil, f.err
	}
	return f.result, nil
}

type joinWorld struct {
	t      *testing.T
	j      *joiner
	remote *fakeJoin
	log    *bytes.Buffer
	at     time.Time
	file   string
	dir    string
}

func joinSetup(t *testing.T, content string) *joinWorld {
	t.Helper()
	base := t.TempDir()
	w := &joinWorld{t: t, remote: &fakeJoin{}, log: &bytes.Buffer{}, at: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), file: filepath.Join(base, "join", "value"), dir: filepath.Join(base, "state")}
	if err := os.MkdirAll(filepath.Dir(w.file), 0o700); err != nil {
		t.Fatal(err)
	}
	if content != "" {
		w.put(content)
	}
	w.remote.result = madeIdentity(t, "0f0e0d0c-0b0a-4908-8706-050403020100", w.at.Add(30*24*time.Hour))
	w.j = &joiner{file: w.file, dir: w.dir, name: "pod-7c9d-x2x4z", version: buildinfo.Version, out: w.log, join: w.remote.join, now: func() time.Time { return w.at }, jitter: func() float64 { return 1 }}
	return w
}

func (w *joinWorld) put(content string) {
	w.t.Helper()
	if err := os.WriteFile(w.file, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *joinWorld) quiet(values ...string) {
	w.t.Helper()
	for _, value := range values {
		if strings.Contains(w.log.String(), value) || strings.Contains(w.log.String(), value[5:21]) || strings.Contains(w.log.String(), value[22:]) {
			w.t.Fatalf("the log repeats the join value: %s", w.log.String())
		}
	}
}

func TestAgentWithoutIdentityJoinsAndSavesIt(t *testing.T) {
	sample := joinSample("3c")
	w := joinSetup(t, sample+"\n")
	loaded, loadErr := agentlink.Load(w.dir)
	id, pause, err := w.j.ensure(context.Background(), loaded, loadErr)
	if err != nil || id == nil || pause != 0 {
		t.Fatalf("join did not succeed: %v (pause %s)", err, pause)
	}
	if len(w.remote.presented) != 1 || w.remote.presented[0] != sample || w.remote.names[0] != "pod-7c9d-x2x4z" || w.remote.versions[0] != buildinfo.Version {
		t.Fatalf("unexpected join call: names %v, versions %v, calls %d", w.remote.names, w.remote.versions, len(w.remote.presented))
	}
	stored, err := agentlink.Load(w.dir)
	if err != nil || stored.AgentID != id.AgentID || string(stored.KeyPEM) != string(id.KeyPEM) {
		t.Fatalf("the joined identity is not in the state directory: %v", err)
	}
	if !strings.Contains(w.log.String(), "agent joined") || !strings.Contains(w.log.String(), id.AgentID) || !strings.Contains(w.log.String(), w.file) {
		t.Fatalf("the join is not logged: %s", w.log.String())
	}
	w.quiet(sample)
	again, pause, err := w.j.ensure(context.Background(), stored, nil)
	if err != nil || again != stored || pause != 0 || len(w.remote.presented) != 1 {
		t.Fatalf("a valid stored identity triggered another join: calls %d, %v", len(w.remote.presented), err)
	}
	var metrics bytes.Buffer
	w.j.WriteMetrics(&metrics)
	if !strings.Contains(metrics.String(), "waf_agent_join_attempts_total 1\n") || !strings.Contains(metrics.String(), "waf_agent_join_refusals_total 0\n") {
		t.Fatalf("metrics: %s", metrics.String())
	}
}

func TestValidStoredIdentityNeverUsesTheJoinFile(t *testing.T) {
	w := joinSetup(t, "")
	stored := madeIdentity(t, "11111111-2222-4333-8444-555555555555", w.at.Add(time.Minute))
	if !w.j.valid(stored, nil) {
		t.Fatal("an unexpired identity is not valid")
	}
	id, pause, err := w.j.ensure(context.Background(), stored, nil)
	if err != nil || id != stored || pause != 0 || len(w.remote.presented) != 0 || w.log.Len() != 0 {
		t.Fatalf("a valid identity touched the join path: %v, calls %d, log %q", err, len(w.remote.presented), w.log.String())
	}
	expired := madeIdentity(t, "11111111-2222-4333-8444-555555555555", w.at)
	if w.j.valid(expired, nil) || w.j.valid(nil, errors.New("no identity")) || w.j.valid(nil, nil) || w.j.valid(stored, errors.New("corrupt")) {
		t.Fatal("an expired, missing or unreadable identity counts as valid")
	}
	sample := joinSample("4d")
	w.put(sample)
	if err := expired.Save(w.dir); err != nil {
		t.Fatal(err)
	}
	id, _, err = w.j.ensure(context.Background(), expired, nil)
	if err != nil || id == nil || id.AgentID != w.remote.result.AgentID || len(w.remote.presented) != 1 {
		t.Fatalf("an expired identity was not replaced by a join: %v", err)
	}
	if stored, err := agentlink.Load(w.dir); err != nil || stored.AgentID != w.remote.result.AgentID {
		t.Fatalf("the expired identity is still in the state directory: %v", err)
	}
}

func TestJoinBackoffIsBoundedAndJittered(t *testing.T) {
	previous := time.Duration(0)
	for failures := 1; failures <= 40; failures++ {
		full, half := joinDelay(failures, 1, 0), joinDelay(failures, 0, 0)
		if full < time.Second || full > 5*time.Minute || half != full/2 || full < previous {
			t.Fatalf("failure %d: full %s, half %s, previous %s", failures, full, half, previous)
		}
		if middle := joinDelay(failures, 0.5, 0); middle <= half || middle >= full {
			t.Fatalf("failure %d: jitter 0.5 gives %s outside %s..%s", failures, middle, half, full)
		}
		previous = full
	}
	if joinDelay(1, 1, 0) != 2*time.Second || joinDelay(2, 1, 0) != 4*time.Second || joinDelay(3, 1, 0) != 8*time.Second || joinDelay(40, 1, 0) != 5*time.Minute {
		t.Fatalf("sequence: %s %s %s %s", joinDelay(1, 1, 0), joinDelay(2, 1, 0), joinDelay(3, 1, 0), joinDelay(40, 1, 0))
	}
	if joinDelay(0, 1, 0) != joinDelay(1, 1, 0) || joinDelay(-3, 1, 0) != joinDelay(1, 1, 0) {
		t.Fatal("a non-positive failure count is not treated as the first failure")
	}
	if got := joinDelay(1, 0, 30*time.Second); got != 30*time.Second {
		t.Fatalf("a server pause of 30s gave %s", got)
	}
	if got := joinDelay(1, 1, time.Hour); got != 15*time.Minute {
		t.Fatalf("a server pause of one hour gave %s", got)
	}
}

func TestRefusedJoinIsReportedOnceAndRetriedWhenTheFileChanges(t *testing.T) {
	first, second := joinSample("5e"), joinSample("6f")
	w := joinSetup(t, first)
	w.remote.err = &agentlink.Rejected{Status: 403, Code: "ENROLLMENT_REJECTED"}
	id, pause, err := w.j.ensure(context.Background(), nil, errors.New("no identity"))
	var refused *agentlink.Rejected
	if id != nil || !errors.As(err, &refused) || pause != 15*time.Second {
		t.Fatalf("refusal: %v, pause %s", err, pause)
	}
	for range 5 {
		w.at = w.at.Add(15 * time.Second)
		if id, pause, err := w.j.attempt(context.Background()); id != nil || err == nil || pause != 15*time.Second {
			t.Fatalf("unchanged file: %v, pause %s", err, pause)
		}
	}
	if len(w.remote.presented) != 1 {
		t.Fatalf("a refused value was presented %d times within five minutes", len(w.remote.presented))
	}
	text := w.log.String()
	if strings.Count(text, "refused") != 1 || !strings.Contains(text, "expired, revoked or used up") || !strings.Contains(text, w.file) {
		t.Fatalf("the refusal must be logged once and name the file: %s", text)
	}
	w.at = w.at.Add(4 * time.Minute)
	if _, _, err := w.j.attempt(context.Background()); err == nil || len(w.remote.presented) != 2 {
		t.Fatalf("the refused value was not retried after five minutes: calls %d", len(w.remote.presented))
	}
	if strings.Count(w.log.String(), "refused") != 1 {
		t.Fatalf("the same refusal was logged again: %s", w.log.String())
	}
	w.put(second)
	w.remote.err = nil
	w.at = w.at.Add(15 * time.Second)
	id, _, err = w.j.attempt(context.Background())
	if err != nil || id == nil || len(w.remote.presented) != 3 || w.remote.presented[2] != second {
		t.Fatalf("a replaced file was not used at the next check: %v, calls %d", err, len(w.remote.presented))
	}
	w.quiet(first, second)
	var metrics bytes.Buffer
	w.j.WriteMetrics(&metrics)
	if !strings.Contains(metrics.String(), "waf_agent_join_attempts_total 3\n") || !strings.Contains(metrics.String(), "waf_agent_join_refusals_total 2\n") {
		t.Fatalf("metrics: %s", metrics.String())
	}
}

func TestJoinRetriesWithBackoffWhileTheControlPlaneIsUnreachable(t *testing.T) {
	sample := joinSample("7a")
	w := joinSetup(t, sample)
	w.remote.err = errors.New("management service is unreachable")
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}
	for index, expected := range want {
		id, pause, err := w.j.attempt(context.Background())
		if id != nil || err == nil || pause != expected {
			t.Fatalf("attempt %d: pause %s, expected %s (%v)", index+1, pause, expected, err)
		}
		w.at = w.at.Add(pause)
	}
	if strings.Count(w.log.String(), "join failed") != 1 || !strings.Contains(w.log.String(), "unreachable") {
		t.Fatalf("a repeated failure must be logged once: %s", w.log.String())
	}
	if _, err := agentlink.Load(w.dir); err == nil {
		t.Fatal("an identity exists although no join succeeded")
	}
	w.remote.err = &agentlink.Rejected{Status: 429, Code: "ENROLL_RATE_LIMITED", RetryAfter: 30 * time.Second}
	if _, pause, err := w.j.attempt(context.Background()); err == nil || pause < 30*time.Second || pause > 5*time.Minute {
		t.Fatalf("rate limit: pause %s (%v)", pause, err)
	}
	if !strings.Contains(w.log.String(), "rate limited") {
		t.Fatalf("the rate limit is not logged: %s", w.log.String())
	}
	w.remote.err = nil
	id, pause, err := w.j.attempt(context.Background())
	if err != nil || id == nil || pause != 0 {
		t.Fatalf("join after recovery: %v", err)
	}
	w.remote.err = errors.New("management service is unreachable")
	if _, pause, _ := w.j.attempt(context.Background()); pause != 2*time.Second {
		t.Fatalf("the backoff was not reset by a success: %s", pause)
	}
	w.quiet(sample)
}

func TestUnusableJoinFileIsReportedWithoutACall(t *testing.T) {
	w := joinSetup(t, "")
	id, pause, err := w.j.attempt(context.Background())
	if id != nil || err == nil || pause != 15*time.Second || !strings.Contains(w.log.String(), "could not be read") {
		t.Fatalf("missing file: %v, pause %s, log %s", err, pause, w.log.String())
	}
	for name, content := range map[string]string{"enrollment code": "ABCDE-FGHJK-MNPQR-STVWX", "blank": "  \n", "truncated": joinSample("8b")[:40]} {
		w.put(content)
		w.at = w.at.Add(15 * time.Second)
		if id, pause, err := w.j.attempt(context.Background()); id != nil || err == nil || pause != 15*time.Second || !strings.Contains(w.log.String(), "does not hold a join token") {
			t.Fatalf("%s: %v, pause %s, log %s", name, err, pause, w.log.String())
		}
		if strings.Contains(w.log.String(), strings.TrimSpace(content)) && strings.TrimSpace(content) != "" {
			t.Fatalf("%s: the log repeats the file content: %s", name, w.log.String())
		}
	}
	if len(w.remote.presented) != 0 {
		t.Fatalf("an unusable file caused %d calls", len(w.remote.presented))
	}
	if got := strings.Count(w.log.String(), "does not hold a join token"); got != 1 {
		t.Fatalf("an unusable file must be reported once, got %d: %s", got, w.log.String())
	}
	sample := joinSample("9c")
	w.put(sample)
	w.at = w.at.Add(15 * time.Second)
	if id, _, err := w.j.attempt(context.Background()); err != nil || id == nil {
		t.Fatalf("a repaired file was not used: %v", err)
	}
}

func TestJoinNameIsDerivedFromTheHostName(t *testing.T) {
	cases := []struct{ configured, host, want string }{
		{"", "waf-agent-7c9d-x2x4z", "waf-agent-7c9d-x2x4z"},
		{"edge-1", "waf-agent-7c9d-x2x4z", "edge-1"},
		{"  ", " node-a ", "node-a"},
		{"", "", "agent"},
		{"", "bad\nname\x00", "badname"},
		{"", strings.Repeat("n", 120), strings.Repeat("n", 80)},
	}
	for _, tc := range cases {
		if got := joinName(tc.configured, tc.host); got != tc.want {
			t.Errorf("joinName(%q, %q) = %q, expected %q", tc.configured, tc.host, got, tc.want)
		}
	}
}
