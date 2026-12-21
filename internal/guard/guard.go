package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/enforce"
	"wafcore/internal/offence"
)

type Config struct {
	Tenant      string
	Environment string
	Engine      *enforce.Engine
	Cache       *enforce.Cache
	Evidence    EvidenceStore
	Automation  bool
	Targets     []string
	External    External
	Protected   []netip.Prefix
	Now         func() time.Time
	Timeout     time.Duration
	Log         io.Writer
}

type External interface {
	Targets(ctx context.Context, event offence.Event) ([]string, error)
	Plan(ctx context.Context, restriction enforce.Restriction, event offence.Event, targets []string) int
	Recall(ctx context.Context, restrictionID, reason, actor string) int
}

type Guard struct {
	cfg      Config
	mu       sync.Mutex
	results  map[string]*atomic.Uint64
	created  [2]atomic.Uint64
	incident atomic.Uint64
	jobs     atomic.Uint64
	reviews  atomic.Uint64
	failures atomic.Uint64
	planned  atomic.Uint64
}

var DefaultProtected = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

func ParseProtected(value string) ([]netip.Prefix, error) {
	switch strings.TrimSpace(value) {
	case "":
		return DefaultProtected, nil
	case "none":
		return nil, nil
	}
	out := []netip.Prefix{}
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "default" {
			out = append(out, DefaultProtected...)
			continue
		}
		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			addr, addrErr := netip.ParseAddr(part)
			if addrErr != nil {
				return nil, fmt.Errorf("invalid protected address: %q", part)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func New(cfg Config) (*Guard, error) {
	if cfg.Tenant == "" || cfg.Environment == "" || cfg.Engine == nil || cfg.Cache == nil || cfg.Evidence == nil {
		return nil, errors.New("enforcement guard requires a scope, a counter and an evidence store")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 300 * time.Millisecond
	}
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	return &Guard{cfg: cfg, results: map[string]*atomic.Uint64{}}, nil
}

func (g *Guard) Run(ctx context.Context, every time.Duration) {
	g.cfg.Cache.Run(ctx, g.cfg.Engine, g.cfg.Tenant, g.cfg.Environment, every, g.cfg.Now)
}

func (g *Guard) Refresh(ctx context.Context) error {
	items, err := g.cfg.Engine.Active(ctx, g.cfg.Tenant, g.cfg.Environment)
	if err != nil {
		return err
	}
	g.cfg.Cache.Replace(items)
	return nil
}

func (g *Guard) Restricted(host, method, route, session, ip string, at time.Time) (string, string, bool) {
	hit, ok := g.cfg.Cache.Load().Match(host, method, route, session, ip, at)
	if !ok {
		return "", "", false
	}
	return hit.ID, hit.Kind, true
}

func (g *Guard) count(result string) {
	g.mu.Lock()
	counter := g.results[result]
	if counter == nil {
		counter = &atomic.Uint64{}
		g.results[result] = counter
	}
	g.mu.Unlock()
	counter.Add(1)
}

func (g *Guard) protected(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	addr = addr.Unmap()
	for _, prefix := range g.cfg.Protected {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (g *Guard) guards(ctx context.Context, event offence.Event) (enforce.Guards, []string, error) {
	out := enforce.Guards{AutomationEnabled: g.cfg.Automation, ScopeSupported: len(g.cfg.Targets) > 0, Targets: g.cfg.Targets, ProtectedIP: true}
	if !event.IPVerified || event.IP == "" {
		return out, nil, nil
	}
	out.ProtectedIP = g.protected(event.IP)
	if !out.AutomationEnabled || out.ProtectedIP {
		return out, nil, nil
	}
	var external []string
	if g.cfg.External != nil {
		found, err := g.cfg.External.Targets(ctx, event)
		if err != nil {
			return out, nil, err
		}
		if len(found) > 0 {
			external = found
			out.Targets = append(append(make([]string, 0, len(g.cfg.Targets)+len(found)), g.cfg.Targets...), found...)
			out.ScopeSupported = true
		}
	}
	if !out.ScopeSupported {
		return out, nil, nil
	}
	found, ok, err := g.cfg.Evidence.Get(ctx, g.cfg.Tenant, g.cfg.Environment, event.IP, g.cfg.Now())
	if err != nil {
		return out, nil, err
	}
	out.IndependentEvidence, out.DedicatedIP = ok, ok && found.Dedicated
	return out, external, nil
}

func (g *Guard) Protected(ip string) bool {
	return g.protected(ip)
}

func (g *Guard) Report(ctx context.Context, event offence.Event) string {
	item := enforce.Event{
		Scope:   enforce.Scope{Tenant: g.cfg.Tenant, Environment: g.cfg.Environment, Host: event.Host, Method: event.Method, Route: event.Route, Family: event.Family, Severity: event.Severity},
		EventID: event.EventID, RequestID: event.RequestID, At: event.At, Session: event.Session, IP: event.IP, IPVerified: event.IPVerified,
		Mode: event.Mode, Origin: event.Origin, Action: event.Action, Applied: event.Applied, ApprovedRule: true,
	}
	if code := enforce.Ineligible(item, nil); code != "" {
		if code == enforce.ExcludedActiveRestriction {
			g.follow(ctx, event)
		}
		g.count(code)
		return code
	}
	limited, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.cfg.Timeout)
	defer cancel()
	guards, external, err := g.guards(limited, event)
	var verdict enforce.Verdict
	if err == nil {
		verdict, err = g.cfg.Engine.Observe(limited, item, guards)
	}
	if err != nil {
		g.failures.Add(1)
		g.count(offence.StoreUnavailable)
		return offence.StoreUnavailable
	}
	if verdict.Counted && len(external) > 0 {
		g.note(limited, event)
	}
	for _, created := range verdict.Created {
		if created.Kind == "ip" {
			g.created[1].Add(1)
		} else {
			g.created[0].Add(1)
		}
		fmt.Fprintf(g.cfg.Log, "local restriction started, id %s, kind %s, route %s %s, expires %s\n", created.ID, created.Kind, created.Method, created.Route, created.ExpiresAt.UTC().Format(time.RFC3339))
		if created.Kind == "ip" && len(external) > 0 {
			g.planned.Add(uint64(g.cfg.External.Plan(limited, created, event, external)))
		}
	}
	for _, active := range verdict.Active {
		g.cfg.Cache.Add(active)
	}
	if verdict.Alert != nil && verdict.Alert.Opened {
		g.incident.Add(1)
		fmt.Fprintf(g.cfg.Log, "incident opened, id %s, route %s %s\n", verdict.Alert.ID, event.Method, event.Route)
	}
	if verdict.Review {
		g.reviews.Add(1)
		fmt.Fprintf(g.cfg.Log, "operator review opened, route %s %s\n", event.Method, event.Route)
	}
	g.jobs.Add(uint64(len(verdict.Jobs)))
	if !verdict.Counted {
		g.count(verdict.Excluded)
		return verdict.Excluded
	}
	g.count(offence.Counted)
	return offence.Counted
}

func (g *Guard) WriteMetrics(w io.Writer) {
	g.mu.Lock()
	names := make([]string, 0, len(g.results))
	for name := range g.results {
		names = append(names, name)
	}
	sort.Strings(names)
	values := make([]uint64, len(names))
	for index, name := range names {
		values[index] = g.results[name].Load()
	}
	g.mu.Unlock()
	for index, name := range names {
		fmt.Fprintf(w, "waf_enforcement_events_total{result=%q} %d\n", strings.ToLower(name), values[index])
	}
	fmt.Fprintf(w, "waf_enforcement_restrictions_created_total{kind=\"session\"} %d\n", g.created[0].Load())
	fmt.Fprintf(w, "waf_enforcement_restrictions_created_total{kind=\"ip\"} %d\n", g.created[1].Load())
	fmt.Fprintf(w, "waf_enforcement_incidents_opened_total %d\n", g.incident.Load())
	fmt.Fprintf(w, "waf_enforcement_reviews_opened_total %d\n", g.reviews.Load())
	fmt.Fprintf(w, "waf_enforcement_jobs_planned_total %d\n", g.jobs.Load())
	fmt.Fprintf(w, "waf_enforcement_external_actions_planned_total %d\n", g.planned.Load())
	fmt.Fprintf(w, "waf_enforcement_store_errors_total %d\n", g.failures.Load())
	g.cfg.Cache.WriteMetrics(w)
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"code": code})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func caller(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates[0].Subject.CommonName
	}
	return ""
}

func decode(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(into) != nil || dec.More() {
		fail(w, http.StatusBadRequest, "REQUEST_INVALID")
		return false
	}
	return true
}

func limit(r *http.Request) int {
	value, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || value < 1 || value > 500 {
		return 100
	}
	return value
}

func (g *Guard) Admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/v1/enforcement/restrictions", func(w http.ResponseWriter, r *http.Request) {
		items, err := g.cfg.Engine.Restrictions(r.Context(), g.cfg.Tenant, g.cfg.Environment, limit(r))
		if err != nil {
			fail(w, http.StatusServiceUnavailable, offence.StoreUnavailable)
			return
		}
		if items == nil {
			items = []enforce.Restriction{}
		}
		reply(w, http.StatusOK, map[string]any{"items": items})
	})
	mux.HandleFunc("POST /internal/v1/enforcement/restrictions/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Reason string `json:"reason"`
		}
		if !decode(w, r, &in) {
			return
		}
		if len(in.Reason) < 5 || len(in.Reason) > 250 || strings.ContainsAny(in.Reason, "\r\n\x00") {
			fail(w, http.StatusBadRequest, "REASON_INVALID")
			return
		}
		item, changed, err := g.cfg.Engine.Revoke(r.Context(), g.cfg.Tenant, g.cfg.Environment, r.PathValue("id"), in.Reason, caller(r))
		if err != nil {
			fail(w, http.StatusServiceUnavailable, offence.StoreUnavailable)
			return
		}
		if !changed {
			fail(w, http.StatusNotFound, "RESTRICTION_NOT_ACTIVE")
			return
		}
		g.cfg.Cache.Remove(item.ID)
		recalled := 0
		if g.cfg.External != nil && item.Kind == "ip" {
			recalled = g.cfg.External.Recall(r.Context(), item.ID, in.Reason, caller(r))
		}
		fmt.Fprintf(g.cfg.Log, "local restriction reverted, id %s, by %s, recalled external actions %d\n", item.ID, caller(r), recalled)
		reply(w, http.StatusOK, item)
	})
	mux.HandleFunc("GET /internal/v1/enforcement/jobs", func(w http.ResponseWriter, r *http.Request) {
		items, err := g.cfg.Engine.Jobs(r.Context(), g.cfg.Tenant, g.cfg.Environment, limit(r))
		if err != nil {
			fail(w, http.StatusServiceUnavailable, offence.StoreUnavailable)
			return
		}
		if items == nil {
			items = []enforce.Job{}
		}
		reply(w, http.StatusOK, map[string]any{"items": items})
	})
	mux.HandleFunc("GET /internal/v1/enforcement/counts", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		scope := enforce.Scope{Tenant: g.cfg.Tenant, Environment: g.cfg.Environment, Host: q.Get("host"), Method: q.Get("method"), Route: q.Get("route"), Family: q.Get("family"), Severity: q.Get("severity")}
		ip, session, err := g.cfg.Engine.Counts(r.Context(), scope, q.Get("session"), q.Get("ip"))
		if err != nil {
			fail(w, http.StatusBadRequest, "SCOPE_INVALID")
			return
		}
		reply(w, http.StatusOK, map[string]int{"ip": ip, "session": session})
	})
	mux.HandleFunc("GET /internal/v1/enforcement/evidence", func(w http.ResponseWriter, r *http.Request) {
		items, err := g.cfg.Evidence.List(r.Context(), g.cfg.Tenant, g.cfg.Environment, g.cfg.Now())
		if err != nil {
			fail(w, http.StatusServiceUnavailable, offence.StoreUnavailable)
			return
		}
		reply(w, http.StatusOK, map[string]any{"items": items})
	})
	mux.HandleFunc("PUT /internal/v1/enforcement/evidence", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			IP         string `json:"ip"`
			Dedicated  bool   `json:"dedicated"`
			TTLSeconds int    `json:"ttl_seconds"`
			Note       string `json:"note"`
		}
		if !decode(w, r, &in) {
			return
		}
		now := g.cfg.Now()
		item := Evidence{IP: in.IP, Dedicated: in.Dedicated, Note: in.Note, By: caller(r), At: now, Until: now.Add(time.Duration(in.TTLSeconds) * time.Second)}
		if in.TTLSeconds < 60 || strings.ContainsAny(in.Note, "\r\n\x00") {
			fail(w, http.StatusBadRequest, "EVIDENCE_INVALID")
			return
		}
		if err := g.cfg.Evidence.Put(r.Context(), g.cfg.Tenant, g.cfg.Environment, item); err != nil {
			fail(w, http.StatusBadRequest, "EVIDENCE_INVALID")
			return
		}
		fmt.Fprintf(g.cfg.Log, "abuse mark recorded, address %s, expires %s, by %s\n", item.IP, item.Until.UTC().Format(time.RFC3339), item.By)
		reply(w, http.StatusOK, item)
	})
	mux.HandleFunc("DELETE /internal/v1/enforcement/evidence/{ip}", func(w http.ResponseWriter, r *http.Request) {
		if err := g.cfg.Evidence.Delete(r.Context(), g.cfg.Tenant, g.cfg.Environment, r.PathValue("ip")); err != nil {
			fail(w, http.StatusServiceUnavailable, offence.StoreUnavailable)
			return
		}
		fmt.Fprintf(g.cfg.Log, "abuse mark removed, address %s, by %s\n", r.PathValue("ip"), caller(r))
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
