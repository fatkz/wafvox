package sim_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	_ "wafcore/internal/waf/custom"
	"wafcore/internal/waf/feed"
	_ "wafcore/internal/waf/providers/akamai"
	_ "wafcore/internal/waf/providers/awswaf"
	_ "wafcore/internal/waf/providers/azurefd"
	_ "wafcore/internal/waf/providers/cloudflare"
	_ "wafcore/internal/waf/providers/crowdsec"
	"wafcore/internal/waf/providers/customfeed"
	_ "wafcore/internal/waf/providers/edgeone"
	_ "wafcore/internal/waf/providers/fastly"
	"wafcore/internal/waf/providers/fortigate"
	_ "wafcore/internal/waf/providers/gcarmor"
	_ "wafcore/internal/waf/providers/haproxy"
	_ "wafcore/internal/waf/providers/nginxplus"
	_ "wafcore/internal/waf/providers/ociwaf"
	"wafcore/internal/waf/providers/panos"
	"wafcore/internal/waf/vault"
	"wafcore/tests/cmd/wafsim/sim"
)

const (
	owner   = "wafvox:demo/test"
	subject = "203.0.113.7"
	host    = "lab.example.com"
)

var (
	pullKinds = []string{"custom_feed", "fortigate", "panos"}
	fileShape = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
)

type swap struct {
	mu    sync.RWMutex
	inner http.Handler
}

func (s *swap) set(handler http.Handler) {
	s.mu.Lock()
	s.inner = handler
	s.mu.Unlock()
}

func (s *swap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	inner := s.inner
	s.mu.RUnlock()
	if inner == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	inner.ServeHTTP(w, r)
}

type lab struct {
	t         *testing.T
	sim       *sim.Sim
	server    *httptest.Server
	client    *http.Client
	dir       string
	vault     *vault.Vault
	publisher *feed.Publisher
	manifest  map[string]sim.Entry
	actions   int
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t}
	front := &swap{}
	l.server = httptest.NewUnstartedServer(front)
	l.server.Config.ErrorLog = nil
	base := "https://" + l.server.Listener.Addr().String()
	pool := x509.NewCertPool()
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	l.client = &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	l.publisher = feed.New(feed.NewMemoryStore(), "demo", "test", time.Now)
	made, err := sim.New(sim.Options{
		BaseURL: base, Host: host, FeedURL: base, HAProxyListen: []string{"127.0.0.1:0", "127.0.0.1:0"},
		DeviceClient: l.client, Feeds: l.publisher,
	})
	if err != nil {
		t.Fatalf("could not build the simulator: %v", err)
	}
	l.sim = made
	t.Cleanup(made.Close)
	if err := made.Listen(); err != nil {
		t.Fatalf("could not open the HAProxy listeners: %v", err)
	}
	l.dir = filepath.Join(t.TempDir(), "vault")
	t.Cleanup(func() { os.Chmod(l.dir, 0o700) })
	if err := made.WriteVault(l.dir, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("could not write the vault: %v", err)
	}
	if l.vault, err = vault.Open(l.dir); err != nil {
		t.Fatalf("could not open the vault: %v", err)
	}
	l.manifest = made.Manifest()
	feeds := map[string]string{}
	for _, kind := range pullKinds {
		cfg := l.config(kind)
		var feedID, ref string
		switch kind {
		case "fortigate":
			feedID, ref, err = fortigate.Access(cfg)
		case "panos":
			feedID, ref, err = panos.Access(cfg)
		default:
			feedID, ref, err = customfeed.Access(cfg)
		}
		if err != nil {
			t.Fatalf("could not derive the %s list credentials: %v", kind, err)
		}
		feeds[feedID] = ref
		if _, err := l.publisher.Create(context.Background(), feedID); err != nil {
			t.Fatalf("could not create the %s list: %v", kind, err)
		}
	}
	lookup := feed.Vault(l.vault, func(feedID string) (string, bool) {
		ref, ok := feeds[feedID]
		return ref, ok
	})
	mux := http.NewServeMux()
	mux.Handle("/feeds/", l.publisher.Handler(feed.Any(feed.Basic(lookup), feed.Bearer(lookup))))
	mux.Handle("/", made.Handler())
	front.set(mux)
	l.server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: made.ClientCAs(), MinVersion: tls.VersionTLS12}
	l.server.StartTLS()
	t.Cleanup(l.server.Close)
	pool.AddCert(l.server.Certificate())
	return l
}

func (l *lab) scope() waf.Scope {
	return waf.Scope{Environment: "test", Host: host, Method: sim.DefaultMethod, Path: sim.DefaultPath}
}

func (l *lab) config(provider string) waf.Config {
	entry := l.manifest[provider]
	return waf.Config{
		ID: "sim-" + strings.ReplaceAll(provider, "_", "-"), Version: 1, Provider: provider, Name: "Simulator / " + provider, Mode: waf.ModeLive,
		Scope: l.scope(), Settings: entry.Settings, Template: entry.Template,
	}
}

func (l *lab) deps(endpoint string) waf.Deps {
	return waf.Deps{HTTP: l.client, Secrets: l.vault, Now: time.Now, Endpoint: endpoint, Owner: owner, Feeds: l.publisher}
}

func (l *lab) open(provider string) waf.Connector {
	l.t.Helper()
	conn, err := waf.Open(l.config(provider), l.deps(l.manifest[provider].Endpoint))
	if err != nil {
		l.t.Fatalf("could not open the %s connector: %v", provider, err)
	}
	return conn
}

func (l *lab) member(ip string) waf.Member {
	l.actions++
	action := fmt.Sprintf("act_sim_%06d", l.actions)
	now := time.Now()
	return waf.Member{
		ActionID: action, OperationID: action + "-add", IP: netip.MustParseAddr(ip), Scope: l.scope(), ReasonCode: "REPEATED_VERIFIED_HIGH",
		RequestedAt: now, ExpiresAt: now.Add(30 * time.Minute),
	}
}

func held(m waf.Member, status waf.Status) waf.Member {
	if status.RemoteRef != "" {
		m.RemoteRef = status.RemoteRef
	}
	m.Pending = status.Operation
	if status.Owner != waf.OwnerForeign {
		m.Claimed = true
	}
	return m
}

func (l *lab) state(provider string) sim.State {
	l.t.Helper()
	state, err := l.sim.State(provider)
	if err != nil {
		l.t.Fatalf("could not read the %s state: %v", provider, err)
	}
	return state
}

func (l *lab) reset(provider string) {
	l.t.Helper()
	if err := l.sim.Reset(provider); err != nil {
		l.t.Fatalf("could not reset %s: %v", provider, err)
	}
}

func rounds(provider string) int {
	if provider == "custom_webhook" {
		return 3
	}
	return 300
}

func (l *lab) pulls(provider string) bool {
	return slices.Contains(pullKinds, provider)
}

func (l *lab) tick(provider string) {
	l.t.Helper()
	if l.pulls(provider) {
		if err := l.sim.Refresh(context.Background(), provider); err != nil {
			l.t.Fatalf("%s device could not pull the list: %v", provider, err)
		}
		return
	}
	time.Sleep(10 * time.Millisecond)
}

func (l *lab) join(provider string, conn waf.Connector, m waf.Member) (waf.Member, waf.Status, waf.Status, error) {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	first, err := conn.Add(ctx, m)
	if err != nil {
		return m, first, first, err
	}
	m = held(m, first)
	status := first
	for range rounds(provider) {
		if status.Presence == waf.Present {
			break
		}
		l.tick(provider)
		if status, err = conn.Status(ctx, m); err != nil {
			return m, first, status, err
		}
		m = held(m, status)
	}
	return m, first, status, nil
}

func (l *lab) leave(provider string, conn waf.Connector, m waf.Member) (waf.Status, error) {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	m.OperationID, m.Pending = m.ActionID+"-remove", ""
	status, err := conn.Remove(ctx, m)
	if err != nil {
		return status, err
	}
	m.Pending = status.Operation
	for range rounds(provider) {
		if status.Presence == waf.Absent {
			break
		}
		l.tick(provider)
		if status, err = conn.Status(ctx, m); err != nil {
			return status, err
		}
		m.Pending = status.Operation
	}
	return status, nil
}

func unsupported(err error) bool {
	return errors.Is(err, sim.ErrUnsupported)
}

func (l *lab) lifecycle(t *testing.T, provider string) {
	entry := l.manifest[provider]
	conn := l.open(provider)
	if conn.Provider() != provider {
		t.Fatalf("connector reported another provider: %s", conn.Provider())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	report, err := conn.Test(ctx, l.scope())
	if err != nil {
		t.Fatalf("connection test failed: %v", err)
	}
	if provider == "custom_webhook" {
		if report.Reachable || report.Authorized || report.ScopeOK {
			t.Fatalf("notification receiver cannot be probed, unexpected report: %+v", report)
		}
	} else if !report.Reachable || !report.Authorized {
		t.Fatalf("simulator was unreachable or the credentials were rejected: %+v", report)
	}
	if report.ScopeOK != entry.RouteScope {
		t.Fatalf("scope proof %v, manifest route_scope %v: %+v", report.ScopeOK, entry.RouteScope, report.ScopeIssues)
	}
	m, first, status, err := l.join(provider, conn, l.member(subject))
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	if !entry.Async && first.Presence != waf.Present {
		t.Fatalf("synchronous provider did not confirm membership in the first reply: %+v", first)
	}
	if provider == "custom_webhook" {
		if status.Presence != waf.Pending || status.Evidence != waf.EvidenceAccepted {
			t.Fatalf("notification must produce acceptance evidence only: %+v", status)
		}
	} else if status.Presence != waf.Present || status.Owner == waf.OwnerForeign {
		t.Fatalf("membership could not be confirmed: %+v", status)
	}
	if status.Evidence != entry.Evidence {
		t.Fatalf("evidence level %s, manifest says %s", status.Evidence, entry.Evidence)
	}
	state := l.state(provider)
	if len(state.Members) != 1 || state.Members[0].Address != subject {
		t.Fatalf("simulator must show a single member: %+v", state)
	}
	only := state.Members[0]
	if only.Owner == string(waf.OwnerForeign) || (only.Marker != "" && only.Owner != string(waf.OwnerOurs)) {
		t.Fatalf("member does not appear to be ours: %+v", only)
	}
	if only.Marker != "" && !strings.Contains(only.Marker, m.ActionID) {
		t.Fatalf("ownership marker does not carry the action id: %+v", only)
	}
	if state.Writes < 1 || state.Calls < 1 {
		t.Fatalf("counters did not advance: %+v", state)
	}
	if l.pulls(provider) != (state.FeedVersion != nil) {
		t.Fatalf("list version must be reported for pull kinds only: %+v", state)
	}
	gone, err := l.leave(provider, conn, m)
	if err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	if provider == "custom_webhook" {
		if gone.Presence != waf.Absent || gone.Evidence != waf.EvidenceAccepted {
			t.Fatalf("notification can only accept the removal: %+v", gone)
		}
	} else if gone.Presence != waf.Absent {
		t.Fatalf("removal could not be confirmed: %+v", gone)
	}
	if left := l.state(provider); len(left.Members) != 0 {
		t.Fatalf("member remained after removal: %+v", left)
	}
}

func (l *lab) foreign(t *testing.T, provider string) {
	l.reset(provider)
	if err := l.sim.Seed(provider, subject); err != nil {
		if unsupported(err) {
			return
		}
		t.Fatalf("could not add the customer record: %v", err)
	}
	if l.pulls(provider) {
		l.tick(provider)
	}
	before := l.state(provider)
	if len(before.Members) != 1 || before.Members[0].Owner != string(waf.OwnerForeign) {
		t.Fatalf("customer record must appear foreign: %+v", before)
	}
	conn := l.open(provider)
	status, err := conn.Add(context.Background(), l.member(subject))
	if err != nil {
		t.Fatalf("add failed while a customer record exists: %v", err)
	}
	if status.Presence != waf.Present || status.Owner != waf.OwnerForeign {
		t.Fatalf("customer record must be reported as foreign: %+v", status)
	}
	after := l.state(provider)
	if after.Writes != before.Writes || len(after.Members) != 1 || after.Members[0].Owner != string(waf.OwnerForeign) {
		t.Fatalf("a write happened while a customer record exists: before %+v after %+v", before, after)
	}
}

func (l *lab) failing(t *testing.T, provider string) {
	l.reset(provider)
	if err := l.sim.Fail(provider, http.StatusTooManyRequests, "7", 1); err != nil {
		if unsupported(err) {
			return
		}
		t.Fatalf("could not set the failure knob: %v", err)
	}
	conn := l.open(provider)
	m := l.member(subject)
	_, err := conn.Add(context.Background(), m)
	if waf.KindOf(err) != waf.RateLimited {
		t.Fatalf("429 reply must count as a rate limit: %v", err)
	}
	var failure *waf.Error
	if !errors.As(err, &failure) || failure.RetryAfter != 7*time.Second {
		t.Fatalf("Retry-After was not carried over: %v", err)
	}
	if state := l.state(provider); len(state.Members) != 0 {
		t.Fatalf("failed write left a member behind: %+v", state)
	}
	if _, _, _, err := l.join(provider, conn, m); err != nil {
		t.Fatalf("failure must have been returned once: %v", err)
	}
	if state := l.state(provider); len(state.Members) != 1 {
		t.Fatalf("retry must leave a single member: %+v", state)
	}
}

func (l *lab) lost(t *testing.T, provider string) {
	l.reset(provider)
	if err := l.sim.Drop(provider); err != nil {
		if unsupported(err) {
			return
		}
		t.Fatalf("could not set the reply-drop knob: %v", err)
	}
	conn := l.open(provider)
	m := l.member(subject)
	status, err := conn.Add(context.Background(), m)
	if err != nil {
		if waf.KindOf(err) != waf.Unknown {
			t.Fatalf("lost reply must count as ambiguous: %v", err)
		}
	} else {
		m = held(m, status)
	}
	if state := l.state(provider); len(state.Members) != 1 {
		t.Fatalf("write whose reply was lost must have been applied: %+v", state)
	}
	m.Claimed = true
	if _, _, status, err = l.join(provider, conn, m); err != nil {
		t.Fatalf("adopting retry failed: %v", err)
	}
	if provider != "custom_webhook" && (status.Presence != waf.Present || status.Owner != waf.OwnerOurs) {
		t.Fatalf("adopting retry must find our record: %+v", status)
	}
	if state := l.state(provider); len(state.Members) != 1 || state.Members[0].Address != subject {
		t.Fatalf("retry created a second record: %+v", state)
	}
}

func (l *lab) clean(t *testing.T, provider string) {
	l.reset(provider)
	state := l.state(provider)
	if len(state.Members) != 0 || state.Writes != 0 || state.Calls != 0 {
		t.Fatalf("reset did not leave a clean state: %+v", state)
	}
	if provider == "custom_webhook" {
		return
	}
	report, err := l.open(provider).Test(context.Background(), l.scope())
	if err != nil || !report.Reachable || !report.Authorized || report.ScopeOK != l.manifest[provider].RouteScope {
		t.Fatalf("reset changed the credentials or the scope: %+v %v", report, err)
	}
}

func TestEveryProviderWorksEndToEnd(t *testing.T) {
	l := newLab(t)
	if len(l.manifest) != 16 {
		t.Fatalf("manifest must list 16 providers: %d", len(l.manifest))
	}
	for _, provider := range l.sim.Providers() {
		t.Run(provider, func(t *testing.T) {
			t.Run("lifecycle", func(t *testing.T) { l.lifecycle(t, provider) })
			t.Run("customer record", func(t *testing.T) { l.foreign(t, provider) })
			t.Run("failure", func(t *testing.T) { l.failing(t, provider) })
			t.Run("lost reply", func(t *testing.T) { l.lost(t, provider) })
			t.Run("reset", func(t *testing.T) { l.clean(t, provider) })
		})
	}
}

func TestRevokedCredentialIsRejectedAndRestored(t *testing.T) {
	l := newLab(t)
	for _, provider := range l.sim.Providers() {
		t.Run(provider, func(t *testing.T) {
			if err := l.sim.Revoke(provider); err != nil {
				if unsupported(err) {
					return
				}
				t.Fatalf("could not revoke the credentials: %v", err)
			}
			conn := l.open(provider)
			m := l.member(subject)
			if l.pulls(provider) {
				if err := l.sim.Refresh(context.Background(), provider); err == nil || err.Error() != "AUTH_FAILED" {
					t.Fatalf("device with revoked credentials could pull the list: %v", err)
				}
			} else if _, err := conn.Add(context.Background(), m); waf.KindOf(err) != waf.Auth {
				t.Fatalf("revoked credentials must give an authorization error: %v", err)
			}
			if err := l.sim.Restore(provider); err != nil {
				if unsupported(err) {
					return
				}
				t.Fatalf("could not restore the credentials: %v", err)
			}
			if _, _, status, err := l.join(provider, l.open(provider), m); err != nil || status.Presence != waf.Present {
				t.Fatalf("add with restored credentials failed: %+v %v", status, err)
			}
		})
	}
}

func TestRestoreKeepsStateOfRebuiltFakes(t *testing.T) {
	l := newLab(t)
	for _, provider := range []string{"cloudflare", "aws_waf", "google_cloud_armor", "azure_front_door", "fastly_edge_acl", "nginx_plus"} {
		t.Run(provider, func(t *testing.T) {
			conn := l.open(provider)
			m, _, _, err := l.join(provider, conn, l.member(subject))
			if err != nil {
				t.Fatalf("add failed: %v", err)
			}
			if err := l.sim.Seed(provider, "198.51.100.0/24"); err != nil {
				t.Fatalf("could not add the customer range: %v", err)
			}
			if err := l.sim.Revoke(provider); err != nil {
				t.Fatalf("could not revoke the credentials: %v", err)
			}
			if err := l.sim.Restore(provider); err != nil {
				t.Fatalf("could not restore the credentials: %v", err)
			}
			state := l.state(provider)
			if len(state.Members) != 2 || state.Members[0].Address != "198.51.100.0/24" || state.Members[0].Owner != "foreign" || state.Members[1].Address != subject {
				t.Fatalf("restore did not preserve the state: %+v", state)
			}
			status, err := l.open(provider).Status(context.Background(), m)
			if err != nil || status.Presence != waf.Present || status.Owner != waf.OwnerOurs {
				t.Fatalf("our record was not found after the restore: %+v %v", status, err)
			}
		})
	}
}

func TestScopeKnobRebindsTheBlockingRule(t *testing.T) {
	l := newLab(t)
	for provider, entry := range l.manifest {
		t.Run(provider, func(t *testing.T) {
			err := l.sim.Scope(provider, sim.Binding{Host: "admin.example.com", Method: "POST", Path: "/login"})
			if !entry.RouteScope {
				if !unsupported(err) {
					t.Fatalf("provider whose scope cannot be proven accepted the scope knob: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("could not change the scope: %v", err)
			}
			conn := l.open(provider)
			report, err := conn.Test(context.Background(), l.scope())
			if err != nil || !report.Reachable || report.ScopeOK || len(report.ScopeIssues) == 0 {
				t.Fatalf("rule bound to another route counted as proof: %+v %v", report, err)
			}
			if err := l.sim.Scope(provider, sim.Binding{Host: host, Method: sim.DefaultMethod, Path: sim.DefaultPath}); err != nil {
				t.Fatalf("could not restore the scope: %v", err)
			}
			if report, err = conn.Test(context.Background(), l.scope()); err != nil || !report.ScopeOK {
				t.Fatalf("restored scope could not be proven: %+v %v", report, err)
			}
		})
	}
}

func TestDelayKnobsHoldAsynchronousCompletion(t *testing.T) {
	l := newLab(t)
	for _, provider := range []string{"cloudflare", "akamai_client_lists", "oci_waf", "fortigate", "panos", "custom_feed"} {
		t.Run(provider, func(t *testing.T) {
			if err := l.sim.Delay(provider, sim.Delay{Hold: true}); err != nil {
				t.Fatalf("could not set the delay: %v", err)
			}
			conn := l.open(provider)
			m := l.member(subject)
			status, err := conn.Add(context.Background(), m)
			if err != nil || status.Presence != waf.Pending {
				t.Fatalf("delayed operation must stay pending: %+v %v", status, err)
			}
			m = held(m, status)
			l.tick(provider)
			if status, err = conn.Status(context.Background(), m); err != nil || status.Presence != waf.Pending {
				t.Fatalf("delayed operation appeared completed: %+v %v", status, err)
			}
			if err := l.sim.Delay(provider, sim.Delay{Release: true}); err != nil {
				t.Fatalf("could not release the delay: %v", err)
			}
			m = held(m, status)
			for range 100 {
				l.tick(provider)
				if status, err = conn.Status(context.Background(), m); err != nil || status.Presence == waf.Present {
					break
				}
				m = held(m, status)
			}
			if err != nil || status.Presence != waf.Present {
				t.Fatalf("released operation did not complete: %+v %v", status, err)
			}
		})
	}
	if err := l.sim.Delay("haproxy", sim.Delay{Hold: true}); !unsupported(err) {
		t.Fatalf("HAProxy does not support the delay knob: %v", err)
	}
}

func TestRepeatedFailuresFollowTheCount(t *testing.T) {
	l := newLab(t)
	if err := l.sim.Fail("fastly_edge_acl", http.StatusServiceUnavailable, "", 2); err != nil {
		t.Fatalf("could not set the failure knob: %v", err)
	}
	conn := l.open("fastly_edge_acl")
	m := l.member(subject)
	for attempt := range 2 {
		if _, err := conn.Add(context.Background(), m); waf.KindOf(err) != waf.Temporary {
			t.Fatalf("attempt %d must give a transient error: %v", attempt+1, err)
		}
	}
	if _, _, status, err := l.join("fastly_edge_acl", conn, m); err != nil || status.Presence != waf.Present {
		t.Fatalf("third attempt must succeed: %+v %v", status, err)
	}
}

func TestRestartLosesOnlyWhatTheProductWouldLose(t *testing.T) {
	l := newLab(t)
	for _, provider := range []string{"haproxy", "nginx_plus", "custom_feed"} {
		conn := l.open(provider)
		if _, _, status, err := l.join(provider, conn, l.member(subject)); err != nil || status.Presence != waf.Present {
			t.Fatalf("%s add failed: %+v %v", provider, status, err)
		}
		if err := l.sim.Restart(provider); err != nil {
			t.Fatalf("could not restart %s: %v", provider, err)
		}
		if state := l.state(provider); len(state.Members) != 0 {
			t.Fatalf("%s kept an in-memory record after the restart: %+v", provider, state)
		}
	}
	if err := l.sim.Offline("custom_feed", true); err != nil {
		t.Fatalf("could not take the device offline: %v", err)
	}
	if err := l.sim.Refresh(context.Background(), "custom_feed"); err == nil || err.Error() != "OFFLINE" {
		t.Fatalf("offline device pulled the list: %v", err)
	}
	if err := l.sim.Offline("custom_feed", false); err != nil {
		t.Fatalf("could not bring the device online: %v", err)
	}
	if err := l.sim.Refresh(context.Background(), "custom_feed"); err != nil {
		t.Fatalf("online device could not pull the list: %v", err)
	}
	if state := l.state("custom_feed"); len(state.Members) != 1 || state.FeedVersion == nil || *state.FeedVersion < 1 {
		t.Fatalf("device did not reload the list: %+v", state)
	}
	if err := l.sim.Offline("cloudflare", true); !unsupported(err) {
		t.Fatalf("non-pull provider accepted the offline knob: %v", err)
	}
}

func TestCustomRestVariantsAuthenticate(t *testing.T) {
	l := newLab(t)
	entry := l.manifest["custom_rest"]
	for _, name := range []string{"hmac", "oauth2"} {
		variant, ok := entry.Variants[name]
		if !ok {
			t.Fatalf("variant %s is missing from the manifest", name)
		}
		cfg := l.config("custom_rest")
		cfg.ID, cfg.Template = "sim-custom-rest-"+name, variant.Template
		conn, err := waf.Open(cfg, l.deps(variant.Endpoint))
		if err != nil {
			t.Fatalf("could not open variant %s: %v", name, err)
		}
		report, err := conn.Test(context.Background(), l.scope())
		if err != nil || !report.Reachable || !report.Authorized {
			t.Fatalf("variant %s could not authenticate: %+v %v", name, report, err)
		}
		if _, _, status, err := l.join("custom_rest", conn, l.member("198.51.100.9")); err != nil || status.Presence != waf.Present {
			t.Fatalf("add with variant %s failed: %+v %v", name, status, err)
		}
	}
	if state := l.state("custom_rest"); len(state.Members) != 2 {
		t.Fatalf("variant records must appear in the state: %+v", state)
	}
}

func TestManifestMatchesTheCatalogue(t *testing.T) {
	l := newLab(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "connectors", "providers.json"))
	if err != nil {
		t.Fatalf("could not read the provider catalogue: %v", err)
	}
	var catalogue []struct {
		ID     string   `json:"id"`
		Config []string `json:"config"`
	}
	if err := json.Unmarshal(raw, &catalogue); err != nil || len(catalogue) != 13 {
		t.Fatalf("could not decode the provider catalogue: %d %v", len(catalogue), err)
	}
	for _, profile := range catalogue {
		entry, ok := l.manifest[profile.ID]
		if !ok {
			t.Errorf("%s is missing from the manifest", profile.ID)
			continue
		}
		got := make([]string, 0, len(entry.Settings))
		for key, value := range entry.Settings {
			got = append(got, key)
			if strings.HasSuffix(key, "_ref") && (!waf.SecretRef(value) || !strings.HasPrefix(value, "agent://secret/sim-")) {
				t.Errorf("%s setting %s is not a vault reference: %s", profile.ID, key, value)
			}
		}
		want := slices.Clone(profile.Config)
		sort.Strings(got)
		sort.Strings(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s setting keys %v, catalogue has %v", profile.ID, got, want)
		}
		if len(entry.Template) != 0 {
			t.Errorf("catalogue provider %s must not carry a template", profile.ID)
		}
	}
	for _, kind := range []string{"custom_rest", "custom_webhook"} {
		if entry := l.manifest[kind]; len(entry.Settings) != 0 || !json.Valid(entry.Template) {
			t.Errorf("%s must carry only a valid template: %+v", kind, entry.Settings)
		}
	}
	for provider, entry := range l.manifest {
		if entry.Provider != provider || entry.Endpoint == "" {
			t.Errorf("manifest entry for %s is incomplete: %+v", provider, entry)
		}
		if !slices.Contains([]string{waf.EvidenceMembership, waf.EvidenceFeed, waf.EvidenceAccepted}, entry.Evidence) {
			t.Errorf("%s unexpected evidence level: %s", provider, entry.Evidence)
		}
	}
	if got := l.manifest["haproxy"].Endpoint; !regexp.MustCompile(`^tcp:127\.0\.0\.1:[1-9][0-9]*,tcp:127\.0\.0\.1:[1-9][0-9]*$`).MatchString(got) {
		t.Errorf("unexpected HAProxy endpoint: %s", got)
	}
	if got := l.manifest["nginx_plus"].Endpoint; strings.Count(got, ",") != 1 || !strings.Contains(got, "/nginx_plus/r1,") || !strings.HasSuffix(got, "/nginx_plus/r2") {
		t.Errorf("unexpected NGINX endpoint: %s", got)
	}
}

func TestVaultFilesAreStrictAndEndpointsFileIsComplete(t *testing.T) {
	l := newLab(t)
	info, err := os.Stat(l.dir)
	if err != nil || info.Mode().Perm() != 0o500 {
		t.Fatalf("vault directory must be 0500: %v %v", info.Mode().Perm(), err)
	}
	if err := os.Chmod(l.dir, 0o700); err != nil {
		t.Fatalf("could not read the vault directory: %v", err)
	}
	entries, err := os.ReadDir(l.dir)
	if err != nil || len(entries) < 16 {
		t.Fatalf("vault files are missing: %d %v", len(entries), err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o400 || !fileShape.MatchString(entry.Name()) || !strings.HasPrefix(entry.Name(), "sim-") {
			t.Errorf("unexpected vault file: %s %v", entry.Name(), info.Mode())
		}
	}
	for provider, entry := range l.manifest {
		for key, value := range entry.Settings {
			if !strings.HasSuffix(key, "_ref") {
				continue
			}
			if _, err := l.vault.Resolve(context.Background(), value); err != nil {
				t.Errorf("%s setting %s could not be resolved in the vault: %v", provider, key, err)
			}
		}
	}
	if err := l.sim.WriteVault(l.dir, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("could not write the vault a second time: %v", err)
	}
	path := filepath.Join(t.TempDir(), "endpoints.json")
	if err := l.sim.WriteEndpoints(path); err != nil {
		t.Fatalf("could not write the endpoints file: %v", err)
	}
	raw, err := os.ReadFile(path)
	var endpoints map[string]string
	if err != nil || json.Unmarshal(raw, &endpoints) != nil || len(endpoints) != 18 {
		t.Fatalf("could not decode the endpoints file: %v %s", err, raw)
	}
	for provider, entry := range l.manifest {
		key := provider
		if len(entry.Template) != 0 {
			key = "sim_" + provider
		}
		if endpoints[key] != entry.Endpoint {
			t.Errorf("%s endpoint is %q in the file, %q in the manifest", key, endpoints[key], entry.Endpoint)
		}
		for variant, item := range entry.Variants {
			if name := key + "_" + variant; endpoints[name] != item.Endpoint {
				t.Errorf("%s endpoint is %q in the file, %q in the manifest", name, endpoints[name], item.Endpoint)
			}
		}
	}
}

func (l *lab) call(method, path string, body any) (int, []byte) {
	l.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			l.t.Fatalf("could not encode the request body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, l.server.URL+path, reader)
	if err != nil {
		l.t.Fatalf("could not build the request: %v", err)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		l.t.Fatalf("could not reach the simulator: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func TestControlSurfaceOverHTTP(t *testing.T) {
	l := newLab(t)
	if status, body := l.call("GET", "/healthz", nil); status != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
		t.Fatalf("unexpected health reply: %d %s", status, body)
	}
	status, body := l.call("GET", "/__sim/manifest", nil)
	var manifest map[string]sim.Entry
	if status != http.StatusOK || json.Unmarshal(body, &manifest) != nil || len(manifest) != 16 || manifest["cloudflare"].Settings["token_ref"] != "agent://secret/sim-cloudflare" {
		t.Fatalf("unexpected manifest reply: %d %s", status, body)
	}
	if status, body = l.call("POST", "/__sim/cloudflare/seed", map[string]string{"cidr": "198.51.100.0/24"}); status != http.StatusOK {
		t.Fatalf("could not add the customer record: %d %s", status, body)
	}
	status, body = l.call("GET", "/__sim/cloudflare/state", nil)
	var state sim.State
	if status != http.StatusOK || json.Unmarshal(body, &state) != nil || len(state.Members) != 1 || state.Members[0].Address != "198.51.100.0/24" || state.Members[0].Owner != "foreign" || state.Members[0].RemoteRef == "" {
		t.Fatalf("unexpected state reply: %d %s", status, body)
	}
	if !strings.Contains(string(body), `"writes"`) || !strings.Contains(string(body), `"calls"`) || strings.Contains(string(body), "feed_version") {
		t.Fatalf("unexpected state fields: %s", body)
	}
	if status, body = l.call("GET", "/__sim/panos/state", nil); status != http.StatusOK || !strings.Contains(string(body), `"feed_version":0`) || !strings.Contains(string(body), `"members":[]`) {
		t.Fatalf("unexpected pull kind state: %d %s", status, body)
	}
	cases := []struct {
		path string
		body any
		want int
		code string
	}{
		{"/__sim/cloudflare/reset", nil, http.StatusOK, ""},
		{"/__sim/cloudflare/fail", map[string]any{"status": 503, "retry_after": 3, "count": 2}, http.StatusOK, ""},
		{"/__sim/cloudflare/fail", map[string]any{"status": 200}, http.StatusBadRequest, "BODY_INVALID"},
		{"/__sim/cloudflare/fail?status=400&count=3", nil, http.StatusOK, ""},
		{"/__sim/cloudflare/fail?status=abc", nil, http.StatusBadRequest, "BODY_INVALID"},
		{"/__sim/cloudflare/fail?status=400&count=many", nil, http.StatusBadRequest, "BODY_INVALID"},
		{"/__sim/cloudflare/fail", nil, http.StatusBadRequest, "BODY_INVALID"},
		{"/__sim/cloudflare/seed", map[string]string{"address": "example"}, http.StatusBadRequest, "BODY_INVALID"},
		{"/__sim/cloudflare/seed", map[string]string{"addr": subject}, http.StatusBadRequest, "BODY_INVALID"},
		{"/__sim/cloudflare/drop", nil, http.StatusOK, ""},
		{"/__sim/cloudflare/delay", map[string]int{"polls": 2}, http.StatusOK, ""},
		{"/__sim/cloudflare/delay", map[string]bool{"release": true}, http.StatusOK, ""},
		{"/__sim/cloudflare/scope", sim.Binding{Host: host, Method: "GET", Path: "/search"}, http.StatusOK, ""},
		{"/__sim/cloudflare/scope", sim.Binding{Host: "*.example.com", Method: "GET", Path: "/"}, http.StatusBadRequest, "BODY_INVALID"},
		{"/__sim/cloudflare/restart", nil, http.StatusOK, ""},
		{"/__sim/cloudflare/revoke", nil, http.StatusOK, ""},
		{"/__sim/cloudflare/restore", nil, http.StatusOK, ""},
		{"/__sim/cloudflare/refresh", nil, http.StatusNotImplemented, "KNOB_NOT_SUPPORTED"},
		{"/__sim/cloudflare/offline", map[string]bool{"offline": true}, http.StatusNotImplemented, "KNOB_NOT_SUPPORTED"},
		{"/__sim/cloudflare/unknown", nil, http.StatusNotImplemented, "KNOB_NOT_SUPPORTED"},
		{"/__sim/haproxy/fail", map[string]int{"status": 503}, http.StatusNotImplemented, "KNOB_NOT_SUPPORTED"},
		{"/__sim/custom_rest/seed", map[string]string{"address": subject}, http.StatusNotImplemented, "KNOB_NOT_SUPPORTED"},
		{"/__sim/custom_rest/restore", nil, http.StatusNotImplemented, "KNOB_NOT_SUPPORTED"},
		{"/__sim/missing/reset", nil, http.StatusNotFound, "PROVIDER_UNKNOWN"},
		{"/__sim/panos/offline", map[string]bool{"offline": true}, http.StatusOK, ""},
		{"/__sim/panos/refresh", nil, http.StatusBadGateway, "KNOB_FAILED"},
		{"/__sim/panos/offline", map[string]bool{"offline": false}, http.StatusOK, ""},
		{"/__sim/panos/refresh", nil, http.StatusOK, ""},
	}
	for _, tc := range cases {
		status, body := l.call("POST", tc.path, tc.body)
		var out struct {
			Code string `json:"code"`
		}
		if status != tc.want || json.Unmarshal(body, &out) != nil || out.Code != tc.code {
			t.Errorf("%s answered %d %s, want %d %s", tc.path, status, body, tc.want, tc.code)
		}
	}
	if status, _ := l.call("GET", "/__sim/missing/state", nil); status != http.StatusNotFound {
		t.Errorf("unknown provider state %d", status)
	}
	if status, _ := l.call("GET", "/missing/api", nil); status != http.StatusNotFound {
		t.Errorf("unknown provider path %d", status)
	}
}
