package agentcmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/enforce"
	"wafcore/internal/engine"
	"wafcore/internal/waf"
	"wafcore/internal/waf/registry"
	"wafcore/internal/waf/tasks"
)

const (
	KindDescribe = "connector.describe"
	KindTest     = "connector.test"
	KindPreview  = "restriction.preview"
)

type Deps struct {
	Tenant      string
	Environment string
	Registry    registry.Store
	Tasks       *tasks.Service
	Engine      *enforce.Engine
	Cache       *enforce.Cache
	Snapshot    func() *engine.Snapshot
	Protected   func(ip string) bool
	Now         func() time.Time
	Wait        time.Duration
	Log         io.Writer
}

type Executor struct {
	deps    Deps
	conn    Connection
	protect ProtectionRunner
	limits  ProtectionLimits
	probing atomic.Bool
}

type Reference struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

type PreviewRequest struct {
	Address    string      `json:"address"`
	Scope      waf.Scope   `json:"scope"`
	RouteID    string      `json:"route_id"`
	ReasonCode string      `json:"reason_code"`
	TTLSeconds int         `json:"ttl_seconds"`
	Connectors []Reference `json:"connectors"`
}

type Target struct {
	ConnectorID string     `json:"connector_id"`
	Version     int        `json:"version"`
	Provider    string     `json:"provider"`
	Mode        string     `json:"mode"`
	Applicable  bool       `json:"applicable"`
	Issues      []string   `json:"issues"`
	Steps       []waf.Step `json:"steps"`
	Rollback    []waf.Step `json:"rollback"`
}

type Description struct {
	Account      string           `json:"account"`
	Capabilities waf.Capabilities `json:"capabilities"`
	Endpoint     string           `json:"endpoint,omitempty"`
}

type failure struct {
	code string
}

func (f *failure) Error() string {
	return f.code
}

func fail(code string) error {
	return &failure{code: code}
}

func New(deps Deps) (*Executor, error) {
	if deps.Tenant == "" || deps.Environment == "" || deps.Registry == nil || deps.Tasks == nil || deps.Engine == nil || deps.Cache == nil || deps.Snapshot == nil || deps.Protected == nil || deps.Now == nil {
		return nil, errors.New("command executor requires a scope, a registry, a job service and a counter engine")
	}
	if deps.Wait <= 0 {
		deps.Wait = 6 * time.Second
	}
	if deps.Log == nil {
		deps.Log = io.Discard
	}
	return &Executor{deps: deps}, nil
}

func decode(payload json.RawMessage, into any) error {
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	if err := dec.Decode(into); err != nil {
		return fail("PAYLOAD_INVALID")
	}
	return nil
}

func LocalID(restriction string) string {
	return "rst_" + strings.ReplaceAll(restriction, "-", "")
}

func digest(scope waf.Scope) string {
	sum := sha256.Sum256([]byte(scope.Environment + "\n" + scope.Host + "\n" + scope.Method + "\n" + scope.Path))
	return hex.EncodeToString(sum[:])
}

func single(text string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" || addr.Unmap().String() != text {
		return netip.Addr{}, fail("ADDRESS_INVALID")
	}
	return addr.Unmap(), nil
}

func (e *Executor) call(ctx context.Context, kind string, payload, into any) error {
	result, code, err := e.deps.Registry.Call(ctx, e.deps.Tenant, e.deps.Environment, kind, payload, e.deps.Wait)
	if errors.Is(err, registry.ErrNoWorker) {
		return fail("WORKER_UNAVAILABLE")
	}
	if err != nil {
		return fail("STORE_UNAVAILABLE")
	}
	if code != "" {
		return fail(code)
	}
	if into != nil && json.Unmarshal(result, into) != nil {
		return fail("WORKER_RESULT_INVALID")
	}
	return nil
}

func (e *Executor) Run(ctx context.Context, command agentlink.Command) agentlink.CommandResult {
	out := agentlink.CommandResult{ID: command.ID}
	if !command.ExpiresAt.IsZero() && !e.deps.Now().Before(command.ExpiresAt) {
		out.Code = "COMMAND_EXPIRED"
		return out
	}
	var result any
	var err error
	switch command.Kind {
	case "connector.put":
		result, err = e.put(ctx, command.Payload)
	case "connector.remove":
		result, err = e.remove(ctx, command.Payload)
	case "connector.test":
		result, err = e.test(ctx, command.Payload)
	case "restriction.preview":
		result, err = e.preview(ctx, command.Payload)
	case "restriction.apply":
		result, err = e.apply(ctx, command.Payload)
	case "restriction.get":
		result, err = e.get(ctx, command.Payload)
	case "restriction.revoke":
		result, err = e.revoke(ctx, command.Payload)
	case "enforcement.halt":
		result, err = e.halt(ctx, command.Payload)
	case "enforcement.resume":
		result, err = e.resume(ctx, command.Payload)
	case "enforcement.stats":
		result, err = e.stats(ctx)
	case KindConnection:
		result, err = e.connection(ctx, command.Payload)
	case KindHandover:
		result, err = e.handover(ctx, command.Payload)
	case KindDiscover:
		result, err = e.discover(ctx, command.Payload)
	case KindProtection:
		result, err = e.protection(ctx, command.Payload)
	default:
		err = fail("KIND_UNKNOWN")
	}
	if err != nil {
		var known *failure
		if errors.As(err, &known) {
			out.Code = known.code
		} else {
			out.Code = "AGENT_FAILED"
		}
		fmt.Fprintf(e.deps.Log, "management command failed, kind %s, code %s\n", command.Kind, out.Code)
		return out
	}
	out.OK, out.Result = true, result
	return out
}

func (e *Executor) put(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		Config     waf.Config          `json:"config"`
		Automation registry.Automation `json:"automation"`
	}
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	entry := registry.Entry{Config: in.Config, Automation: in.Automation, UpdatedAt: e.deps.Now().UTC()}
	if entry.Validate() != nil {
		return nil, fail("CONNECTOR_INVALID")
	}
	var described Description
	if err := e.call(ctx, KindDescribe, map[string]any{"config": in.Config}, &described); err != nil {
		return nil, err
	}
	if described.Account == "" {
		return nil, fail("WORKER_RESULT_INVALID")
	}
	entry.Account, entry.Capabilities, entry.Endpoint = described.Account, described.Capabilities, described.Endpoint
	if err := e.deps.Registry.Put(ctx, e.deps.Tenant, e.deps.Environment, entry); err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	if err := e.deps.Tasks.ResumeConnector(ctx, e.deps.Tenant, e.deps.Environment, entry.Config.ID); err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	fmt.Fprintf(e.deps.Log, "connection activated, id %s, version %d, provider %s, mode %s\n", entry.Config.ID, entry.Config.Version, entry.Config.Provider, entry.Config.Mode)
	return map[string]any{}, nil
}

func (e *Executor) remove(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		ID string `json:"id"`
	}
	if err := decode(payload, &in); err != nil || in.ID == "" {
		return nil, fail("PAYLOAD_INVALID")
	}
	if err := e.deps.Registry.Remove(ctx, e.deps.Tenant, e.deps.Environment, in.ID); err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	fmt.Fprintf(e.deps.Log, "connection disabled, id %s\n", in.ID)
	return map[string]any{}, nil
}

func (e *Executor) test(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		Config waf.Config `json:"config"`
	}
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	if in.Config.Validate() != nil {
		return nil, fail("CONNECTOR_INVALID")
	}
	var out struct {
		Report waf.Report `json:"report"`
	}
	if err := e.call(ctx, KindTest, map[string]any{"config": in.Config}, &out); err != nil {
		return nil, err
	}
	if out.Report.Reachable && out.Report.Authorized && len(out.Report.Missing) == 0 {
		active, found, err := e.deps.Registry.Get(ctx, e.deps.Tenant, e.deps.Environment, in.Config.ID)
		if err == nil && found && active.Config.Version == in.Config.Version {
			e.deps.Tasks.ResumeConnector(ctx, e.deps.Tenant, e.deps.Environment, in.Config.ID)
		}
	}
	return out, nil
}

func (e *Executor) local(scope waf.Scope, routeID string, addr netip.Addr) (bool, []string) {
	issues := []string{}
	snapshot := e.deps.Snapshot()
	switch {
	case snapshot == nil:
		issues = append(issues, "POLICY_UNAVAILABLE")
	case !snapshot.Serves(scope.Host):
		issues = append(issues, "HOST_NOT_SERVED")
	default:
		info, found := snapshot.Locate(scope.Method, scope.Path)
		switch {
		case !found || info.ID != routeID || info.Path != scope.Path:
			issues = append(issues, "ROUTE_UNKNOWN")
		case info.Mode != engine.ModeEnforce:
			issues = append(issues, "ROUTE_NOT_ENFORCED")
		}
	}
	if e.deps.Protected(addr.String()) {
		issues = append(issues, "ADDRESS_PROTECTED")
	}
	return len(issues) == 0, issues
}

func (e *Executor) preview(ctx context.Context, payload json.RawMessage) (any, error) {
	var in PreviewRequest
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	addr, err := single(in.Address)
	if err != nil {
		return nil, err
	}
	if in.Scope.Validate() != nil || in.TTLSeconds < 60 || in.TTLSeconds > 3600 || len(in.Connectors) > 32 {
		return nil, fail("PAYLOAD_INVALID")
	}
	applicable, issues := e.local(in.Scope, in.RouteID, addr)
	targets := []Target{}
	if len(in.Connectors) > 0 {
		var out struct {
			Targets []Target `json:"targets"`
		}
		if err := e.call(ctx, KindPreview, in, &out); err != nil {
			return nil, err
		}
		targets = out.Targets
	}
	return map[string]any{"local": map[string]any{"applicable": applicable, "issues": issues}, "targets": targets}, nil
}

func (e *Executor) apply(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		RestrictionID string      `json:"restriction_id"`
		Address       string      `json:"address"`
		Scope         waf.Scope   `json:"scope"`
		RouteID       string      `json:"route_id"`
		ReasonCode    string      `json:"reason_code"`
		ExpiresAt     time.Time   `json:"expires_at"`
		Connectors    []Reference `json:"connectors"`
		Actor         string      `json:"actor"`
	}
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	addr, err := single(in.Address)
	if err != nil {
		return nil, err
	}
	if in.Scope.Validate() != nil || len(in.RestrictionID) < 12 || in.ReasonCode == "" || len(in.Connectors) > 32 {
		return nil, fail("PAYLOAD_INVALID")
	}
	if ok, issues := e.local(in.Scope, in.RouteID, addr); !ok {
		return nil, fail(issues[0])
	}
	now := e.deps.Now()
	restriction, _, err := e.deps.Engine.Impose(ctx, enforce.Imposition{
		Tenant: e.deps.Tenant, Environment: e.deps.Environment, Host: in.Scope.Host, Method: in.Scope.Method, Route: in.Scope.Path,
		Kind: enforce.KindIP, Subject: addr.String(), ID: LocalID(in.RestrictionID), ExpiresAt: in.ExpiresAt, Reason: in.ReasonCode, Actor: in.Actor,
	})
	if errors.Is(err, enforce.ErrInvalid) {
		return nil, fail("RESTRICTION_INVALID")
	}
	if err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	e.deps.Cache.Add(restriction)
	actions, rejected := []map[string]string{}, []map[string]string{}
	refs := []tasks.ConnectorRef{}
	for _, wanted := range in.Connectors {
		entry, found, err := e.deps.Registry.Get(ctx, e.deps.Tenant, e.deps.Environment, wanted.ID)
		switch {
		case err != nil:
			return nil, fail("STORE_UNAVAILABLE")
		case !found:
			rejected = append(rejected, map[string]string{"connector_id": wanted.ID, "code": "CONNECTOR_UNKNOWN"})
		case entry.Config.Version != wanted.Version:
			rejected = append(rejected, map[string]string{"connector_id": wanted.ID, "code": "CONNECTOR_VERSION_MISMATCH"})
		case !entry.Covers(in.Scope.Host, in.Scope.Method, in.Scope.Path):
			rejected = append(rejected, map[string]string{"connector_id": wanted.ID, "code": "SCOPE_MISMATCH"})
		case entry.Excepted(addr):
			rejected = append(rejected, map[string]string{"connector_id": wanted.ID, "code": "ADDRESS_EXCEPTED"})
		default:
			refs = append(refs, tasks.ConnectorRef{ID: entry.Config.ID, Version: entry.Config.Version, Provider: entry.Config.Provider, Account: entry.Account, Mode: entry.Config.Mode})
		}
	}
	if len(refs) > 0 {
		planned, err := e.deps.Tasks.Plan(ctx, tasks.Plan{
			Tenant: e.deps.Tenant, Environment: e.deps.Environment, ParentID: restriction.ID, IP: addr, Scope: in.Scope, RouteID: in.RouteID, ReasonCode: in.ReasonCode,
			ScopeDigest: digest(in.Scope), RequestedAt: now, ExpiresAt: restriction.ExpiresAt, Connectors: refs,
		})
		switch {
		case errors.Is(err, tasks.ErrQueueFull):
			for _, ref := range refs {
				rejected = append(rejected, map[string]string{"connector_id": ref.ID, "code": "QUEUE_FULL"})
			}
		case err != nil:
			for _, ref := range refs {
				rejected = append(rejected, map[string]string{"connector_id": ref.ID, "code": "PLAN_FAILED"})
			}
		default:
			for _, action := range planned {
				actions = append(actions, map[string]string{"action_id": action.ActionID, "connector_id": action.ConnectorID})
			}
		}
	}
	fmt.Fprintf(e.deps.Log, "operator restriction applied, id %s, route %s %s, targets %d, rejected %d\n", restriction.ID, in.Scope.Method, in.Scope.Path, len(actions), len(rejected))
	return map[string]any{"local_id": restriction.ID, "actions": actions, "rejected": rejected}, nil
}

func (e *Executor) find(ctx context.Context, id string) (enforce.Restriction, bool, error) {
	items, err := e.deps.Engine.Restrictions(ctx, e.deps.Tenant, e.deps.Environment, 1000)
	if err != nil {
		return enforce.Restriction{}, false, err
	}
	for _, item := range items {
		if item.ID == id {
			return item, true, nil
		}
	}
	return enforce.Restriction{}, false, nil
}

func (e *Executor) get(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		RestrictionID string `json:"restriction_id"`
		LocalID       string `json:"local_id"`
	}
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	if in.LocalID == "" {
		in.LocalID = LocalID(in.RestrictionID)
	}
	restriction, found, err := e.find(ctx, in.LocalID)
	if err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	var local any
	if found {
		local = map[string]any{"state": restriction.State, "starts_at": restriction.StartsAt.UTC(), "expires_at": restriction.ExpiresAt.UTC()}
	}
	children, err := e.deps.Tasks.Children(ctx, e.deps.Tenant, e.deps.Environment, in.LocalID)
	if err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	actions := []map[string]any{}
	for _, child := range children {
		item := map[string]any{
			"action_id": child.ActionID, "connector_id": child.ConnectorID, "connector_version": child.ConnectorVersion, "provider": child.Provider, "mode": child.Mode,
			"state": child.State, "verification_level": child.VerificationLevel, "remote_ref": child.RemoteRef, "expires_at": child.ExpiresAt.UTC(),
			"attempts": child.Attempts, "error_code": child.ErrorCode, "overdue": child.Overdue,
		}
		if entry, found, err := e.deps.Registry.Get(ctx, e.deps.Tenant, e.deps.Environment, child.ConnectorID); err == nil && found && entry.Config.Version == child.ConnectorVersion {
			item["endpoint"] = entry.Endpoint
		}
		if child.CheckedAt != nil {
			item["checked_at"] = child.CheckedAt.UTC()
		}
		actions = append(actions, item)
	}
	return map[string]any{"local": local, "actions": actions}, nil
}

func (e *Executor) revoke(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		RestrictionID string `json:"restriction_id"`
		LocalID       string `json:"local_id"`
		OperationID   string `json:"operation_id"`
		Reason        string `json:"reason"`
		Actor         string `json:"actor"`
	}
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	if in.LocalID == "" {
		in.LocalID = LocalID(in.RestrictionID)
	}
	if len(in.OperationID) < 12 || len(in.OperationID) > 80 || len(in.Reason) < 5 || len(in.Reason) > 250 || strings.ContainsAny(in.Reason, "\r\n\x00") {
		return nil, fail("PAYLOAD_INVALID")
	}
	if _, _, err := e.deps.Engine.Revoke(ctx, e.deps.Tenant, e.deps.Environment, in.LocalID, in.Reason, in.Actor); err != nil && !errors.Is(err, enforce.ErrInvalid) {
		return nil, fail("STORE_UNAVAILABLE")
	}
	e.deps.Cache.Remove(in.LocalID)
	children, err := e.deps.Tasks.Children(ctx, e.deps.Tenant, e.deps.Environment, in.LocalID)
	if err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	receipts := []map[string]string{}
	for _, child := range children {
		receipt, status, err := e.deps.Tasks.Revoke(ctx, e.deps.Tenant, e.deps.Environment, child.ActionID, in.OperationID+"-"+child.ActionID[len(child.ActionID)-8:], in.Reason, in.Actor)
		if err != nil {
			return nil, fail("STORE_UNAVAILABLE")
		}
		label := "accepted"
		switch status {
		case tasks.Duplicate:
			label = "duplicate"
		case tasks.Conflict:
			label = "conflict"
		case tasks.Missing:
			label = "missing"
		}
		receipts = append(receipts, map[string]string{"action_id": child.ActionID, "receipt_id": receipt, "status": label})
	}
	fmt.Fprintf(e.deps.Log, "operator restriction reverted, id %s, targets %d\n", in.LocalID, len(receipts))
	return map[string]any{"receipts": receipts}, nil
}

func (e *Executor) halt(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		Level  string `json:"level"`
		Reason string `json:"reason"`
		Actor  string `json:"actor"`
	}
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	previous, _, _ := e.deps.Tasks.Halted(ctx, e.deps.Tenant, e.deps.Environment)
	if err := e.deps.Tasks.Halt(ctx, e.deps.Tenant, e.deps.Environment, in.Level, in.Reason, in.Actor); err != nil {
		if errors.Is(err, tasks.ErrInvalid) {
			return nil, fail("HALT_INVALID")
		}
		return nil, fail("STORE_UNAVAILABLE")
	}
	fmt.Fprintf(e.deps.Log, "external writes halted, level %s\n", in.Level)
	return map[string]any{"previous": previous}, nil
}

func (e *Executor) resume(ctx context.Context, payload json.RawMessage) (any, error) {
	var in struct {
		Actor string `json:"actor"`
	}
	if err := decode(payload, &in); err != nil {
		return nil, err
	}
	previous, _, _ := e.deps.Tasks.Halted(ctx, e.deps.Tenant, e.deps.Environment)
	if err := e.deps.Tasks.Resume(ctx, e.deps.Tenant, e.deps.Environment, in.Actor); err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	fmt.Fprintln(e.deps.Log, "external writes resumed")
	return map[string]any{"previous": previous}, nil
}

func (e *Executor) stats(ctx context.Context) (any, error) {
	stats, err := e.deps.Tasks.Stats(ctx, e.deps.Tenant, e.deps.Environment)
	if err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	level, reason, err := e.deps.Tasks.Halted(ctx, e.deps.Tenant, e.deps.Environment)
	if err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	raised, err := e.deps.Tasks.Alerts(ctx, e.deps.Tenant, e.deps.Environment, 100)
	if err != nil {
		return nil, fail("STORE_UNAVAILABLE")
	}
	alerts := []map[string]any{}
	for _, alert := range raised {
		alerts = append(alerts, map[string]any{"id": alert.ID, "kind": alert.Kind, "severity": alert.Severity, "action_id": alert.ActionID, "connector_id": alert.ConnectorID, "code": alert.Code, "at": alert.At.UTC(), "open": alert.Open})
	}
	depth := stats.Depth
	if depth == nil {
		depth = map[string]int{}
	}
	paused := stats.PausedConnectors
	if paused == nil {
		paused = []string{}
	}
	return map[string]any{
		"halt": level, "reason": reason, "depth": depth, "adds": stats.Adds, "removals": stats.Removals, "verifications": stats.Verifications,
		"oldest_age_seconds": int(stats.OldestAge / time.Second), "overdue_removals": stats.OverdueRemovals, "paused_connectors": paused, "alerts": alerts,
	}, nil
}
