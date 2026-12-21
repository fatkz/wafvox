package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"wafcore/internal/decisionapi"
	"wafcore/internal/enforce"
	"wafcore/internal/engine"
	"wafcore/internal/offence"
	"wafcore/internal/waf"
	"wafcore/internal/waf/registry"
	"wafcore/internal/waf/tasks"
)

type external struct {
	scope    decisionapi.Scope
	registry registry.Store
	tasks    *tasks.Service
	snapshot func() *engine.Snapshot
	now      func() time.Time
	log      io.Writer

	mu      sync.Mutex
	entries []registry.Entry
	loaded  time.Time
	pending map[string]*deferred
}

type deferred struct {
	until      time.Time
	connectors map[string]bool
}

func scopeDigest(scope waf.Scope) string {
	sum := sha256.Sum256([]byte(scope.Environment + "\n" + scope.Host + "\n" + scope.Method + "\n" + scope.Path))
	return hex.EncodeToString(sum[:])
}

func (x *external) list(ctx context.Context) ([]registry.Entry, error) {
	x.mu.Lock()
	entries, fresh := x.entries, time.Since(x.loaded) < 2*time.Second
	x.mu.Unlock()
	if fresh {
		return entries, nil
	}
	found, err := x.registry.List(ctx, x.scope.Tenant, x.scope.Environment)
	if err != nil {
		return nil, err
	}
	x.mu.Lock()
	x.entries, x.loaded = found, time.Now()
	x.mu.Unlock()
	return found, nil
}

func eligible(entries []registry.Entry, host, method, route string, addr netip.Addr) []registry.Entry {
	var out []registry.Entry
	for _, entry := range entries {
		if !entry.Automation.Enabled || !entry.Capabilities.RouteScope || !entry.Covers(host, method, route) || entry.Excepted(addr) {
			continue
		}
		if addr.Is4() && !entry.Capabilities.IPv4 || addr.Is6() && !entry.Capabilities.IPv6 {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func (x *external) Targets(ctx context.Context, event offence.Event) ([]string, error) {
	addr, err := netip.ParseAddr(event.IP)
	if err != nil {
		return nil, nil
	}
	entries, err := x.list(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, entry := range eligible(entries, event.Host, event.Method, event.Route, addr.Unmap()) {
		out = append(out, entry.Config.ID)
	}
	return out, nil
}

func (x *external) track(ctx context.Context, host, method, route, ip string, mark registry.Mark) ([]registry.Mark, bool) {
	tracker, ok := x.registry.(registry.Tracker)
	if !ok {
		return nil, false
	}
	marks, err := tracker.Track(ctx, x.scope.Tenant, x.scope.Environment, strings.ToLower(host)+"\n"+method+"\n"+route+"\n"+ip, mark, x.now())
	return marks, err == nil
}

func (x *external) Note(ctx context.Context, event offence.Event) {
	addr, err := netip.ParseAddr(event.IP)
	if err != nil {
		return
	}
	entries, err := x.list(ctx)
	if err != nil {
		return
	}
	for _, entry := range eligible(entries, event.Host, event.Method, event.Route, addr.Unmap()) {
		if !entry.Automation.Policy().Floor() {
			x.track(ctx, event.Host, event.Method, event.Route, addr.Unmap().String(), registry.Mark{ID: event.EventID, At: event.At, Signal: event.Family, Severity: event.Severity})
			return
		}
	}
}

func (x *external) hold(restriction enforce.Restriction, connectors map[string]bool, now time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.pending == nil {
		x.pending = map[string]*deferred{}
	}
	for id, item := range x.pending {
		if !item.until.After(now) {
			delete(x.pending, id)
		}
	}
	x.pending[restriction.ID] = &deferred{until: restriction.ExpiresAt, connectors: connectors}
}

func (x *external) waiting(ctx context.Context, restriction enforce.Restriction, entries []registry.Entry, addr netip.Addr, now time.Time) map[string]bool {
	x.mu.Lock()
	item := x.pending[restriction.ID]
	out := map[string]bool{}
	if item != nil {
		for id := range item.connectors {
			out[id] = true
		}
	}
	x.mu.Unlock()
	if item != nil {
		return out
	}
	children, err := x.tasks.Children(ctx, x.scope.Tenant, x.scope.Environment, restriction.ID)
	if err != nil {
		return nil
	}
	for _, entry := range eligible(entries, restriction.Host, restriction.Method, restriction.Route, addr) {
		if !entry.Automation.Policy().Floor() {
			out[entry.Config.ID] = true
		}
	}
	for _, child := range children {
		delete(out, child.ConnectorID)
	}
	held := make(map[string]bool, len(out))
	for id := range out {
		held[id] = true
	}
	x.hold(restriction, held, now)
	return out
}

func (x *external) settle(restrictionID string, opened []string) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if item := x.pending[restrictionID]; item != nil {
		for _, id := range opened {
			delete(item.connectors, id)
		}
	}
}

func (x *external) open(ctx context.Context, restriction enforce.Restriction, addr netip.Addr, due []registry.Entry, now time.Time) []string {
	groups := map[time.Time][]tasks.ConnectorRef{}
	for _, entry := range due {
		expires := restriction.ExpiresAt
		if entry.Automation.TTLSeconds > 0 {
			expires = restriction.StartsAt.Add(entry.Automation.Policy().TTL)
		}
		if !expires.After(now) {
			fmt.Fprintf(x.log, "external restriction not planned, connector %s, reason duration already elapsed\n", entry.Config.ID)
			continue
		}
		ok, err := x.registry.Admit(ctx, x.scope.Tenant, x.scope.Environment, entry.Config.ID, entry.Automation.MaxNewPerMinute, now)
		if err != nil || !ok {
			fmt.Fprintf(x.log, "external restriction not planned, connector %s, reason %s\n", entry.Config.ID, map[bool]string{true: "store unreachable", false: "per-minute limit reached"}[err != nil])
			continue
		}
		groups[expires] = append(groups[expires], tasks.ConnectorRef{ID: entry.Config.ID, Version: entry.Config.Version, Provider: entry.Config.Provider, Account: entry.Account, Mode: entry.Config.Mode})
	}
	if len(groups) == 0 {
		return nil
	}
	scope := waf.Scope{Environment: x.scope.Environment, Host: restriction.Host, Method: restriction.Method, Path: restriction.Route}
	routeID := ""
	if snapshot := x.snapshot(); snapshot != nil {
		if info, found := snapshot.Locate(restriction.Method, restriction.Route); found {
			routeID = info.ID
		}
	}
	var opened []string
	for expires, refs := range groups {
		planned, err := x.tasks.Plan(ctx, tasks.Plan{
			Tenant: x.scope.Tenant, Environment: x.scope.Environment, ParentID: restriction.ID, IP: addr, Scope: scope, RouteID: routeID, ReasonCode: "REPEATED_ATTACKS",
			ScopeDigest: scopeDigest(scope), RequestedAt: now, ExpiresAt: expires, Connectors: refs,
		})
		if err != nil {
			reason := "planning failed"
			if errors.Is(err, tasks.ErrQueueFull) {
				reason = "queue full"
			}
			fmt.Fprintf(x.log, "external restriction not planned, restriction %s, reason %s\n", restriction.ID, reason)
			continue
		}
		for _, action := range planned {
			opened = append(opened, action.ConnectorID)
		}
	}
	if len(opened) > 0 {
		fmt.Fprintf(x.log, "external restriction planned, restriction %s, targets %d\n", restriction.ID, len(opened))
	}
	return opened
}

func (x *external) Plan(ctx context.Context, restriction enforce.Restriction, event offence.Event, targets []string) int {
	parsed, err := netip.ParseAddr(restriction.Subject)
	if err != nil {
		return 0
	}
	addr := parsed.Unmap()
	entries, err := x.list(ctx)
	if err != nil {
		return 0
	}
	now := x.now()
	var marks []registry.Mark
	tracked, known := false, false
	var due []registry.Entry
	later := map[string]bool{}
	for _, target := range targets {
		for _, entry := range entries {
			if entry.Config.ID != target {
				continue
			}
			policy := entry.Automation.Policy()
			if policy.Floor() {
				due = append(due, entry)
				continue
			}
			if !tracked {
				marks, known = x.track(ctx, restriction.Host, restriction.Method, restriction.Route, addr.String(), registry.Mark{ID: event.EventID, At: event.At, Signal: event.Family, Severity: event.Severity})
				tracked = true
			}
			if known && policy.Met(marks, now) {
				due = append(due, entry)
				continue
			}
			later[target] = true
			fmt.Fprintf(x.log, "external restriction deferred, connector %s, restriction %s, reason connector threshold not reached\n", target, restriction.ID)
		}
	}
	x.hold(restriction, later, now)
	return len(x.open(ctx, restriction, addr, due, now))
}

func (x *external) Follow(ctx context.Context, restriction enforce.Restriction, event offence.Event) int {
	parsed, err := netip.ParseAddr(restriction.Subject)
	if err != nil {
		return 0
	}
	addr := parsed.Unmap()
	entries, err := x.list(ctx)
	if err != nil {
		return 0
	}
	now := x.now()
	waiting := x.waiting(ctx, restriction, entries, addr, now)
	if len(waiting) == 0 {
		return 0
	}
	marks, known := x.track(ctx, restriction.Host, restriction.Method, restriction.Route, addr.String(), registry.Mark{ID: event.EventID, At: event.At, Signal: restriction.Family, Severity: restriction.Severity})
	if !known {
		return 0
	}
	var due []registry.Entry
	for _, entry := range eligible(entries, restriction.Host, restriction.Method, restriction.Route, addr) {
		if waiting[entry.Config.ID] && entry.Automation.Policy().Met(marks, now) {
			due = append(due, entry)
		}
	}
	if len(due) == 0 {
		return 0
	}
	opened := x.open(ctx, restriction, addr, due, now)
	x.settle(restriction.ID, opened)
	return len(opened)
}

func (x *external) Recall(ctx context.Context, restrictionID, reason, actor string) int {
	recalled, err := x.tasks.RevokeParent(ctx, x.scope.Tenant, x.scope.Environment, restrictionID, "op_"+restrictionID, reason, actor)
	if err != nil {
		if !errors.Is(err, tasks.ErrNotFound) {
			fmt.Fprintf(x.log, "external actions could not be recalled, restriction %s\n", restrictionID)
		}
		return 0
	}
	return len(recalled)
}

func (x *external) Lookup(ctx context.Context, id string) (decisionapi.Action, bool, error) {
	found, ok, err := x.tasks.Get(ctx, x.scope.Tenant, x.scope.Environment, id)
	if err != nil || !ok {
		return decisionapi.Action{}, false, err
	}
	a := found.Action
	return decisionapi.Action{
		ActionID: a.ActionID, Provider: a.Provider, ParentID: a.ParentID, ConnectorID: a.ConnectorID, ConnectorVersion: a.ConnectorVersion, ScopeDigest: a.ScopeDigest,
		VerificationLevel: a.VerificationLevel, ReasonCode: a.ReasonCode, RouteID: a.RouteID, State: a.State, ExpiresAt: a.ExpiresAt, CheckedAt: a.CheckedAt, ErrorCode: a.ErrorCode, RemoteRef: a.RemoteRef,
	}, true, nil
}

func (x *external) Withdraw(ctx context.Context, id, operationID, reason, caller string) (string, decisionapi.Status, error) {
	receipt, status, err := x.tasks.Revoke(ctx, x.scope.Tenant, x.scope.Environment, id, operationID, reason, caller)
	if err != nil {
		return "", 0, err
	}
	switch status {
	case tasks.Accepted:
		return receipt, decisionapi.Accepted, nil
	case tasks.Duplicate:
		return receipt, decisionapi.Duplicate, nil
	case tasks.Conflict:
		return receipt, decisionapi.Conflict, nil
	}
	return receipt, decisionapi.Missing, nil
}

func effective(policy registry.Policy) map[string]any {
	return map[string]any{"severity": policy.Severity, "window_seconds": int(policy.Window / time.Second), "threshold": policy.Threshold, "distinct_signals": policy.Distinct, "ttl_seconds": int(policy.TTL / time.Second)}
}

func (x *external) forget() {
	x.mu.Lock()
	x.entries, x.loaded = nil, time.Time{}
	x.mu.Unlock()
}

func (x *external) admin() http.Handler {
	x.tasks.Owned(newTaskOwner().current)
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, status int, value any) {
		body, _ := json.Marshal(value)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		w.Write(body)
	}
	mux.HandleFunc("GET /internal/v1/waf/connectors", func(w http.ResponseWriter, r *http.Request) {
		entries, err := x.registry.List(r.Context(), x.scope.Tenant, x.scope.Environment)
		if err != nil {
			write(w, http.StatusServiceUnavailable, map[string]string{"code": "STORE_UNAVAILABLE"})
			return
		}
		items := []map[string]any{}
		for _, entry := range entries {
			items = append(items, map[string]any{
				"id": entry.Config.ID, "version": entry.Config.Version, "provider": entry.Config.Provider, "mode": entry.Config.Mode, "account": entry.Account,
				"scope": entry.Config.Scope, "automation": entry.Automation, "updated_at": entry.UpdatedAt, "endpoint": entry.Endpoint, "policy": effective(entry.Automation.Policy()),
			})
		}
		write(w, http.StatusOK, map[string]any{"connectors": items})
	})
	mux.HandleFunc("GET /internal/v1/waf/actions", func(w http.ResponseWriter, r *http.Request) {
		var found []tasks.Detail
		var err error
		if parent := r.URL.Query().Get("parent"); parent != "" {
			found, err = x.tasks.Children(r.Context(), x.scope.Tenant, x.scope.Environment, parent)
		} else {
			found, err = x.tasks.List(r.Context(), x.scope.Tenant, x.scope.Environment, 500)
		}
		if err != nil {
			write(w, http.StatusServiceUnavailable, map[string]string{"code": "STORE_UNAVAILABLE"})
			return
		}
		items := []map[string]any{}
		for _, item := range found {
			view := map[string]any{
				"action_id": item.ActionID, "parent_id": item.ParentID, "connector_id": item.ConnectorID, "connector_version": item.ConnectorVersion, "provider": item.Provider,
				"mode": item.Mode, "account": item.Account, "address": item.IP, "scope": item.Scope, "route_id": item.RouteID, "state": item.State,
				"verification_level": item.VerificationLevel, "remote_ref": item.RemoteRef, "error_code": item.ErrorCode, "reason_code": item.ReasonCode,
				"expires_at": item.ExpiresAt.UTC(), "requested_at": item.RequestedAt.UTC(), "updated_at": item.UpdatedAt.UTC(), "attempts": item.Attempts,
				"owned": item.Owned, "foreign": item.Foreign, "overdue": item.Overdue, "revoke_reason": item.RevokeReason, "steps": item.Steps,
			}
			if item.CheckedAt != nil {
				view["checked_at"] = item.CheckedAt.UTC()
			}
			view["owner"], view["ownerless"] = item.Owner, item.Ownerless
			items = append(items, view)
		}
		write(w, http.StatusOK, map[string]any{"actions": items})
	})
	mux.HandleFunc("GET /internal/v1/waf/stats", func(w http.ResponseWriter, r *http.Request) {
		stats, err := x.tasks.Stats(r.Context(), x.scope.Tenant, x.scope.Environment)
		if err != nil {
			write(w, http.StatusServiceUnavailable, map[string]string{"code": "STORE_UNAVAILABLE"})
			return
		}
		alerts, err := x.tasks.Alerts(r.Context(), x.scope.Tenant, x.scope.Environment, 100)
		if err != nil {
			write(w, http.StatusServiceUnavailable, map[string]string{"code": "STORE_UNAVAILABLE"})
			return
		}
		if alerts == nil {
			alerts = []tasks.Alert{}
		}
		write(w, http.StatusOK, map[string]any{
			"halt": stats.Halt, "depth": stats.Depth, "adds": stats.Adds, "removals": stats.Removals, "verifications": stats.Verifications,
			"oldest_age_seconds": int(stats.OldestAge / time.Second), "overdue_removals": stats.OverdueRemovals, "paused_connectors": stats.PausedConnectors, "alerts": alerts,
		})
	})
	return mux
}
