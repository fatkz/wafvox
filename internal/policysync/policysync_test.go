package policysync

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

type fakeTarget struct {
	mu     sync.Mutex
	active *engine.Snapshot
	shadow *engine.Snapshot
	swaps  int
}

func (f *fakeTarget) Swap(next *engine.Snapshot) *engine.Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.active
	f.active = next
	f.swaps++
	return old
}

func (f *fakeTarget) SetShadow(next *engine.Snapshot) *engine.Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.shadow
	f.shadow = next
	return old
}

func (f *fakeTarget) version() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active == nil {
		return ""
	}
	return f.active.Version()
}

func (f *fakeTarget) shadowVersion() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.shadow == nil {
		return ""
	}
	return f.shadow.Version()
}

type fixture struct {
	t       *testing.T
	public  ed25519.PublicKey
	private ed25519.PrivateKey
	scope   policy.Scope
	target  *fakeTarget
	dir     string
	manager *Manager
	retired []*engine.Snapshot
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, public: public, private: private, target: &fakeTarget{}, dir: t.TempDir(),
		scope: policy.Scope{Tenant: "0190a1f0-0000-7000-8000-000000000001", Environment: "0190a1f0-0000-7000-8000-000000000002", Site: "0190a1f0-0000-7000-8000-000000000003"}}
	f.manager = f.fresh()
	return f
}

func (f *fixture) fresh() *Manager {
	m := New(f.public, f.scope, f.dir, f.target)
	m.retire = func(old *engine.Snapshot) {
		f.retired = append(f.retired, old)
		old.Close()
	}
	return m
}

func (f *fixture) envelope(serial int64, edit func(*policy.Bundle)) string {
	f.t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		f.t.Fatal(err)
	}
	bundle.Tenant, bundle.Environment, bundle.Site.ID = f.scope.Tenant, f.scope.Environment, f.scope.Site
	bundle.Serial = serial
	bundle.Version = "rev-" + string(rune('0'+serial))
	bundle.IssuedAt = time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	if edit != nil {
		edit(bundle)
	}
	data, err := policy.Sign(f.private, bundle)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(data)
}

func code(err error) string {
	var refused *Refusal
	if errors.As(err, &refused) {
		return refused.Code
	}
	if err == nil {
		return ""
	}
	return "OTHER:" + err.Error()
}

func tamper(t *testing.T, envelope string, mutate func(*policy.Envelope)) string {
	t.Helper()
	var parsed policy.Envelope
	if err := json.Unmarshal([]byte(envelope), &parsed); err != nil {
		t.Fatal(err)
	}
	mutate(&parsed)
	data, err := json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestValidAssignmentIsAppliedPersistedAndReported(t *testing.T) {
	f := newFixture(t)
	bootstrap, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := engine.Compile(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	defer fallback.Close()
	f.manager.Fallback(fallback)
	if r := f.manager.Report(); r != (Report{AppliedLabel: "rev-1"}) {
		t.Fatalf("unexpected initial report: %+v", r)
	}
	if err = f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2", Envelope: f.envelope(2, nil)}}); err != nil {
		t.Fatal(err)
	}
	if f.target.version() != "rev-2" {
		t.Fatalf("active version %q", f.target.version())
	}
	if r := f.manager.Report(); r != (Report{AppliedSerial: 2, AppliedLabel: "rev-2"}) {
		t.Fatalf("unexpected report: %+v", r)
	}
	info, err := os.Stat(filepath.Join(f.dir, "policy.active.json"))
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("last good bundle was not stored safely: %v %v", err, info)
	}
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2"}}); err != nil || f.target.swaps != 1 {
		t.Fatalf("assignment without an envelope was reapplied: %v, swaps %d", err, f.target.swaps)
	}
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2", Envelope: f.envelope(2, nil)}}); err != nil || f.target.swaps != 1 {
		t.Fatalf("the same version was reapplied: %v, swaps %d", err, f.target.swaps)
	}
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 3, Label: "rev-3", Envelope: f.envelope(3, nil)}}); err != nil {
		t.Fatal(err)
	}
	if f.target.version() != "rev-3" || len(f.retired) != 1 || f.retired[0].Version() != "rev-2" {
		t.Fatalf("previous version was not retired: %q %d", f.target.version(), len(f.retired))
	}
}

func TestRejectedPackagesKeepTheRunningVersion(t *testing.T) {
	f := newFixture(t)
	good := f.envelope(2, nil)
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2", Envelope: good}}); err != nil {
		t.Fatal(err)
	}
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	foreign := *f
	foreign.private = otherKey
	wrongScope := *f
	wrongScope.scope.Site = "0190a1f0-0000-7000-8000-00000000ffff"
	next := f.envelope(3, nil)
	cases := map[string]struct {
		envelope string
		want     string
	}{
		"malformed signature": {tamper(t, next, func(e *policy.Envelope) {
			e.Signature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		}), "SIGNATURE_INVALID"},
		"tampered content":       {tamper(t, next, func(e *policy.Envelope) { e.Payload = e.Payload[:len(e.Payload)-8] + "AAAAAAA=" }), "SIGNATURE_INVALID"},
		"other key":              {foreign.envelope(3, nil), "SIGNATURE_INVALID"},
		"other scope":            {wrongScope.envelope(3, nil), "SCOPE_MISMATCH"},
		"stale serial":           {f.envelope(1, nil), "SERIAL_STALE"},
		"missing serial":         {f.envelope(0, func(b *policy.Bundle) { b.Version = "rev-9" }), "SERIAL_INVALID"},
		"same serial other name": {f.envelope(2, func(b *policy.Bundle) { b.Version = "rev-22" }), "SERIAL_REUSED"},
		"not json":               {"hello", "ENVELOPE_INVALID"},
		"empty envelope object":  {"{}", "SIGNATURE_INVALID"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := f.manager.Apply(Assignment{Active: &Offer{Serial: 3, Label: "rev-3", Envelope: c.envelope}})
			if code(err) != c.want {
				t.Fatalf("error code %q, want %q", code(err), c.want)
			}
			if f.target.version() != "rev-2" || f.target.swaps != 1 {
				t.Fatalf("rejected bundle changed the running version: %q", f.target.version())
			}
			if r := f.manager.Report(); r.AppliedSerial != 2 || r.Error != c.want {
				t.Fatalf("unexpected report: %+v", r)
			}
			stored, err := os.ReadFile(filepath.Join(f.dir, "policy.active.json"))
			if err != nil || string(stored) != good {
				t.Fatal("rejected bundle overwrote the last good bundle")
			}
		})
	}
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 3, Label: "rev-3", Envelope: next}}); err != nil {
		t.Fatal(err)
	}
	if r := f.manager.Report(); r.AppliedSerial != 3 || r.Error != "" {
		t.Fatalf("error was not cleared after a valid bundle: %+v", r)
	}
}

func TestRestartRestoresLastGoodPackageAndIgnoresTamperedFile(t *testing.T) {
	f := newFixture(t)
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 4, Label: "rev-4", Envelope: f.envelope(4, nil)}, Shadow: &Offer{Serial: 5, Label: "rev-5", Envelope: f.envelope(5, nil)}}); err != nil {
		t.Fatal(err)
	}
	f.target = &fakeTarget{}
	restarted := f.fresh()
	if err := restarted.Restore(); err != nil {
		t.Fatal(err)
	}
	if f.target.version() != "rev-4" || f.target.shadowVersion() != "rev-5" {
		t.Fatalf("versions after restart: %q / %q", f.target.version(), f.target.shadowVersion())
	}
	if r := restarted.Report(); r != (Report{AppliedSerial: 4, AppliedLabel: "rev-4", ShadowSerial: 5}) {
		t.Fatalf("unexpected report: %+v", r)
	}
	path := filepath.Join(f.dir, "policy.active.json")
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), `"signature":"`, `"signature":"A`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	f.target = &fakeTarget{}
	broken := f.fresh()
	if err := broken.Restore(); code(err) != "SIGNATURE_INVALID" {
		t.Fatalf("corrupted file was accepted: %v", err)
	}
	if f.target.version() != "" || broken.Report().Error != "SIGNATURE_INVALID" {
		t.Fatalf("a policy was loaded from a corrupted file: %q", f.target.version())
	}
	empty := New(f.public, f.scope, t.TempDir(), &fakeTarget{})
	if err := empty.Restore(); err != nil {
		t.Fatalf("directory without records returned an error: %v", err)
	}
}

func TestShadowFollowsAssignmentAndNeverReplacesActive(t *testing.T) {
	f := newFixture(t)
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2", Envelope: f.envelope(2, nil)}}); err != nil {
		t.Fatal(err)
	}
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2"}, Shadow: &Offer{Serial: 3, Label: "rev-3", Envelope: f.envelope(3, nil)}}); err != nil {
		t.Fatal(err)
	}
	if f.target.version() != "rev-2" || f.target.shadowVersion() != "rev-3" || f.manager.Report().ShadowSerial != 3 {
		t.Fatalf("unexpected shadow assignment: %q / %q", f.target.version(), f.target.shadowVersion())
	}
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2"}, Shadow: &Offer{Serial: 3, Label: "rev-3"}}); err != nil || f.target.shadowVersion() != "rev-3" {
		t.Fatalf("shadow assignment without an envelope broke the shadow: %v", err)
	}
	bad := tamper(t, f.envelope(4, nil), func(e *policy.Envelope) { e.KeyID = "0000000000000000" })
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2"}, Shadow: &Offer{Serial: 4, Label: "rev-4", Envelope: bad}}); code(err) != "SIGNATURE_INVALID" || f.target.shadowVersion() != "rev-3" {
		t.Fatalf("malformed shadow bundle was accepted: %v %q", err, f.target.shadowVersion())
	}
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2"}}); err != nil {
		t.Fatal(err)
	}
	if f.target.shadowVersion() != "" || f.manager.Report().ShadowSerial != 0 {
		t.Fatal("shadow was not removed when the assignment was withdrawn")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "policy.shadow.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("shadow file was not deleted")
	}
}

func TestUncompilablePolicyIsRefusedBeforeSwap(t *testing.T) {
	f := newFixture(t)
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2", Envelope: f.envelope(2, nil)}}); err != nil {
		t.Fatal(err)
	}
	clash := f.envelope(3, func(b *policy.Bundle) {
		b.Routes = append(b.Routes,
			policy.Route{ID: "a-v1", Method: "GET", Path: "/items/{id}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, PathParams: []policy.Param{{Name: "id", Type: "integer"}}},
			policy.Route{ID: "b-v1", Method: "GET", Path: "/items/{sku}", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{}, PathParams: []policy.Param{{Name: "sku", Type: "string"}}})
	})
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 3, Label: "rev-3", Envelope: clash}}); code(err) != "COMPILE_FAILED" {
		t.Fatalf("bundle that does not compile was accepted: %v", err)
	}
	if f.target.version() != "rev-2" {
		t.Fatalf("running version changed: %q", f.target.version())
	}
}

func TestWithdrawnAssignmentFallsBackAndNeverAcceptsTheOldSerialAgain(t *testing.T) {
	bootstrap, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	fallback, err := engine.Compile(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	defer fallback.Close()
	for name, base := range map[string]*engine.Snapshot{"with bootstrap bundle": fallback, "in managed mode": nil} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.manager.Fallback(base)
			if base != nil {
				f.target.Swap(base)
			}
			if err := f.manager.Apply(Assignment{}); err != nil || f.manager.Report().AppliedSerial != 0 {
				t.Fatalf("withdrawal acted without an assigned version: %v", err)
			}
			cancelled := f.envelope(3, nil)
			if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 3, Label: "rev-3", Envelope: cancelled}}); err != nil {
				t.Fatal(err)
			}
			if err := f.manager.Apply(Assignment{}); err != nil {
				t.Fatal(err)
			}
			want := ""
			if base != nil {
				want = base.Version()
			}
			if f.target.version() != want {
				t.Fatalf("withdrawn version is still running: %q", f.target.version())
			}
			if r := f.manager.Report(); r.AppliedSerial != 0 || r.AppliedLabel != want || r.Error != "" {
				t.Fatalf("unexpected report: %+v", r)
			}
			if base != nil && len(f.retired) != 1 {
				t.Fatalf("bootstrap snapshot was retired or the previous version was not released: %d", len(f.retired))
			}
			if _, err := os.Stat(filepath.Join(f.dir, "policy.active.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("withdrawn bundle stayed on disk")
			}
			for _, replay := range []string{cancelled, f.envelope(2, nil)} {
				if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 3, Label: "rev-3", Envelope: replay}}); code(err) != "SERIAL_STALE" || f.target.version() != want {
					t.Fatalf("withdrawn or stale bundle was reapplied: %v", err)
				}
			}
			f.target = &fakeTarget{}
			restarted := f.fresh()
			restarted.Fallback(base)
			if err := restarted.Restore(); err != nil {
				t.Fatal(err)
			}
			if err := restarted.Apply(Assignment{Active: &Offer{Serial: 3, Label: "rev-3", Envelope: cancelled}}); code(err) != "SERIAL_STALE" {
				t.Fatalf("withdrawn bundle was accepted after restart: %v", err)
			}
			if err := restarted.Apply(Assignment{Active: &Offer{Serial: 4, Label: "rev-4", Envelope: f.envelope(4, nil)}}); err != nil || f.target.version() != "rev-4" {
				t.Fatalf("next version was not applied: %v %q", err, f.target.version())
			}
		})
	}
}

func TestPreparedBundleIsCompiledAndTheSignedFileIsKept(t *testing.T) {
	f := newFixture(t)
	envelope := f.envelope(2, func(b *policy.Bundle) {
		b.Routes = append(b.Routes, policy.Route{ID: "lookup-v1", Method: "GET", Path: "/lookup", Mode: "enforce", AdditionalQuery: "reject",
			Query: []policy.Param{{Name: "term", Type: "string"}}})
	})
	f.manager.Prepare(policy.OfferAll)
	if err := f.manager.Apply(Assignment{Active: &Offer{Serial: 2, Label: "rev-2", Envelope: envelope}}); err != nil {
		t.Fatal(err)
	}
	f.target.mu.Lock()
	offered := f.target.active.ReviewFields()
	f.target.mu.Unlock()
	if !slices.Contains(offered, "term") {
		t.Fatalf("the prepared bundle was not compiled, offered fields %v", offered)
	}
	stored, err := os.ReadFile(filepath.Join(f.dir, "policy.active.json"))
	if err != nil || string(stored) != envelope {
		t.Fatalf("the stored file is not the signed envelope: %v", err)
	}
	f.target = &fakeTarget{}
	restarted := f.fresh()
	restarted.Prepare(policy.OfferAll)
	if err := restarted.Restore(); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.target.active.ReviewFields(), "term") {
		t.Fatal("the restored bundle was not prepared")
	}
}
