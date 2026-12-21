package manage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/ids"
	"wafcore/internal/waf"
)

const (
	reasonCode      = "MANUAL_OPERATOR"
	maxTargets      = 20
	maxSteps        = 50
	minTTL          = 60
	maxTTL          = 3600
	maxTokenLength  = 200
	snapshotReason  = "SNAPSHOT"
	notReported     = "NOT_REPORTED"
	rejectedDefault = "REJECTED"
	localProvider   = "local"

	rowRequested = "requested"
	rowActive    = "active"
	rowPartial   = "partial"
	rowRevoking  = "revoking"
	rowRevoked   = "revoked"
	rowExpired   = "expired"
	rowFailed    = "failed"
)

var (
	actionShape  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
	remoteShape  = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,160}$`)
	actionStates = map[string]bool{"pending": true, "submitted": true, "confirmed": true, "revoking": true, "revoked": true, "expired": true, "failed": true}
	localStates  = map[string]bool{"active": true, "revoked": true, "expired": true}
	evidence     = map[string]bool{"": true, waf.EvidenceNone: true, waf.EvidenceAccepted: true, waf.EvidenceFeed: true, waf.EvidenceMembership: true, waf.EvidenceEnforcement: true, waf.EvidenceRemoval: true}
)

type selected struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	Version     int    `json:"version"`
	Provider    string `json:"provider"`
	Mode        string `json:"mode"`
	NetworkWide bool   `json:"network_wide"`
}

func unrouted(report []byte) bool {
	var seen struct {
		Capabilities *struct {
			RouteScope bool `json:"route_scope"`
		} `json:"capabilities"`
	}
	return len(report) > 0 && json.Unmarshal(report, &seen) == nil && seen.Capabilities != nil && !seen.Capabilities.RouteScope
}

type pointer struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

type previewRequest struct {
	SiteID     string     `json:"site_id"`
	Address    string     `json:"address"`
	RouteID    string     `json:"route_id"`
	Scope      waf.Scope  `json:"scope"`
	TTLSeconds int        `json:"ttl_seconds"`
	Reason     string     `json:"reason"`
	Connectors []selected `json:"connectors"`
	EventID    string     `json:"event_id,omitempty"`
}

func (p previewRequest) pointers() []pointer {
	out := make([]pointer, 0, len(p.Connectors))
	for _, item := range p.Connectors {
		out = append(out, pointer{ID: item.Slug, Version: item.Version})
	}
	return out
}

func (p previewRequest) digest(actor, org string) (string, error) {
	encoded, err := json.Marshal(struct {
		Request      previewRequest `json:"request"`
		Actor        string         `json:"actor"`
		Organization string         `json:"organization"`
	}{p, actor, org})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

type planLocal struct {
	Applicable bool  `json:"applicable"`
	Issues     []any `json:"issues"`
}

type planTarget struct {
	ConnectorID string `json:"connector_id"`
	Slug        string `json:"slug"`
	Version     int    `json:"version"`
	Provider    string `json:"provider"`
	Mode        string `json:"mode"`
	NetworkWide bool   `json:"network_wide"`
	Applicable  bool   `json:"applicable"`
	Issues      []any  `json:"issues"`
	Steps       []any  `json:"steps"`
	Rollback    []any  `json:"rollback"`
}

type plan struct {
	Local   planLocal    `json:"local"`
	Targets []planTarget `json:"targets"`
}

type planSummary struct {
	Targets       int `json:"targets"`
	Applicable    int `json:"applicable"`
	NotApplicable int `json:"not_applicable"`
	NetworkWide   int `json:"network_wide"`
}

type previewView struct {
	PreviewID     string        `json:"preview_id"`
	ExpiresAt     string        `json:"expires_at"`
	ApprovalToken string        `json:"approval_token"`
	SiteID        string        `json:"site_id"`
	Address       string        `json:"address"`
	RouteID       string        `json:"route_id"`
	Scope         waf.Scope     `json:"scope"`
	TTLSeconds    int           `json:"ttl_seconds"`
	Reason        string        `json:"reason"`
	NetworkWide   bool          `json:"network_wide"`
	Local         planLocal     `json:"local"`
	Targets       []planTarget  `json:"targets"`
	Summary       planSummary   `json:"summary"`
	Event         *eventBinding `json:"event,omitempty"`
}

func exact(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(into); err != nil {
		return reject(http.StatusBadGateway, codeInvalid)
	}
	return nil
}

func array(items []any) []any {
	if items == nil {
		return []any{}
	}
	return items
}

func steps(items []any) ([]any, bool) {
	if len(items) > maxSteps {
		return nil, false
	}
	for _, item := range items {
		if _, isObject := item.(map[string]any); !isObject {
			return nil, false
		}
	}
	mask(items, 0)
	return array(items), true
}

func planOf(raw []byte, chosen []selected) (plan, error) {
	var answer struct {
		Local *struct {
			Applicable *bool `json:"applicable"`
			Issues     []any `json:"issues"`
		} `json:"local"`
		Targets []struct {
			ConnectorID string `json:"connector_id"`
			Applicable  *bool  `json:"applicable"`
			Issues      []any  `json:"issues"`
			Steps       []any  `json:"steps"`
			Rollback    []any  `json:"rollback"`
		} `json:"targets"`
	}
	out := plan{Targets: []planTarget{}}
	if err := exact(raw, &answer); err != nil {
		return out, err
	}
	invalid := reject(http.StatusBadGateway, codeInvalid)
	if answer.Local == nil || answer.Local.Applicable == nil || len(answer.Targets) != len(chosen) {
		return out, invalid
	}
	out.Local = planLocal{Applicable: *answer.Local.Applicable, Issues: array(answer.Local.Issues)}
	for _, want := range chosen {
		found := false
		for _, got := range answer.Targets {
			if got.ConnectorID != want.Slug {
				continue
			}
			forward, valid := steps(got.Steps)
			backward, reversible := steps(got.Rollback)
			if found || got.Applicable == nil || !valid || !reversible {
				return out, invalid
			}
			found = true
			out.Targets = append(out.Targets, planTarget{ConnectorID: want.ID, Slug: want.Slug, Version: want.Version, Provider: want.Provider, Mode: want.Mode, NetworkWide: want.NetworkWide,
				Applicable: *got.Applicable, Issues: array(got.Issues), Steps: forward, Rollback: backward})
		}
		if !found {
			return out, invalid
		}
	}
	return out, nil
}

func (p plan) summary() planSummary {
	out := planSummary{Targets: len(p.Targets)}
	for _, target := range p.Targets {
		switch {
		case !target.Applicable:
			out.NotApplicable++
		case target.NetworkWide:
			out.Applicable++
			out.NetworkWide++
		default:
			out.Applicable++
		}
	}
	return out
}

func (s *service) previewRestriction(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		SiteID       *string    `json:"site_id"`
		Address      *string    `json:"address"`
		RouteID      *string    `json:"route_id"`
		Scope        *waf.Scope `json:"scope"`
		TTLSeconds   *int       `json:"ttl_seconds"`
		Reason       *string    `json:"reason"`
		ConnectorIDs []string   `json:"connector_ids"`
		EventID      *string    `json:"event_id"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	request := previewRequest{SiteID: str(in.SiteID), Address: str(in.Address), RouteID: str(in.RouteID), EventID: str(in.EventID), Connectors: []selected{}}
	reason, valid := reasonOf(in.Reason)
	unique := map[string]bool{}
	for _, id := range in.ConnectorIDs {
		if !core.UUID.MatchString(id) || unique[id] {
			unique = nil
			break
		}
		unique[id] = true
	}
	code := ""
	bound := in.EventID != nil
	switch _, routed := routable(request.Address); {
	case bound && !eventShape.MatchString(request.EventID):
		code = "EVENT_INVALID"
	case !routed && !(bound && request.Address == ""):
		code = "ADDRESS_INVALID"
	case in.TTLSeconds == nil || *in.TTLSeconds < minTTL || *in.TTLSeconds > maxTTL:
		code = "TTL_INVALID"
	case !valid:
		code = "REASON_INVALID"
	case !routeShape.MatchString(request.RouteID) && !(bound && request.RouteID == ""):
		code = "ROUTE_INVALID"
	case in.Scope == nil || in.Scope.Validate() != nil:
		code = "SCOPE_INVALID"
	case unique == nil || len(in.ConnectorIDs) > maxTargets:
		code = "CONNECTORS_INVALID"
	}
	if code != "" {
		core.Fail(w, http.StatusBadRequest, code)
		return
	}
	request.Scope, request.TTLSeconds, request.Reason = *in.Scope, *in.TTLSeconds, reason
	ctx := r.Context()
	var commandID, author string
	var source *eventBinding
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		site, err := s.site(ctx, tx, actor, request.SiteID)
		if err != nil {
			return err
		}
		if request.Scope.Host != site.hostname {
			return reject(http.StatusBadRequest, "SCOPE_INVALID")
		}
		if bound {
			if source, err = s.bindEvent(ctx, tx, actor, &request); err != nil {
				return err
			}
		}
		for _, id := range in.ConnectorIDs {
			item := selected{ID: id}
			var state string
			var active *int
			var mode *string
			var report []byte
			err := tx.QueryRow(ctx, `SELECT c.slug, c.provider, c.state, c.active_version, v.mode, v.report FROM waf.connectors c
				LEFT JOIN waf.connector_versions v ON v.connector_id = c.id AND v.version = c.active_version
				WHERE c.id = $1 AND c.site_id = $2 AND c.state <> 'deleted'`, id, site.id).Scan(&item.Slug, &item.Provider, &state, &active, &mode, &report)
			if errors.Is(err, pgx.ErrNoRows) {
				return reject(http.StatusNotFound, "CONNECTOR_UNKNOWN")
			}
			if err != nil {
				return err
			}
			if state != stateActive || active == nil || mode == nil {
				return reject(http.StatusConflict, "CONNECTOR_NOT_ACTIVE")
			}
			item.Version, item.Mode, item.NetworkWide = *active, *mode, unrouted(report)
			request.Connectors = append(request.Connectors, item)
		}
		sort.Slice(request.Connectors, func(i, j int) bool { return request.Connectors[i].Slug < request.Connectors[j].Slug })
		if author, err = s.author(ctx, tx, actor); err != nil {
			return err
		}
		payload := map[string]any{"address": request.Address, "scope": request.Scope, "route_id": request.RouteID, "reason_code": reasonCode, "ttl_seconds": request.TTLSeconds, "connectors": request.pointers()}
		commandID, err = s.enqueue(ctx, tx, actor, site.id, author, "restriction.preview", payload)
		return err
	})
	if failed(w, err) {
		return
	}
	raw, err := s.await(ctx, actor.OrgID, commandID)
	if failed(w, err) {
		return
	}
	planned, err := planOf(raw, request.Connectors)
	if failed(w, err) {
		return
	}
	approval, hash, err := authn.Token("apr_")
	if failed(w, err) {
		return
	}
	summary := planned.summary()
	out := previewView{ApprovalToken: approval, SiteID: request.SiteID, Address: request.Address, RouteID: request.RouteID, Scope: request.Scope, TTLSeconds: request.TTLSeconds, Reason: request.Reason,
		NetworkWide: summary.NetworkWide > 0, Local: planned.Local, Targets: planned.Targets, Summary: summary, Event: source}
	ctx = context.WithoutCancel(ctx)
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		digest, err := request.digest(author, actor.OrgID)
		if err != nil {
			return err
		}
		stored, err := json.Marshal(request)
		if err != nil {
			return err
		}
		result, err := json.Marshal(planned)
		if err != nil {
			return err
		}
		now := s.app.Now()
		expires := now.Add(previewLifetime)
		err = tx.QueryRow(ctx, "INSERT INTO waf.restriction_previews (org_id, site_id, actor_id, digest, request, result, approval_hash, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id::text",
			actor.OrgID, request.SiteID, author, digest, stored, result, hex.EncodeToString(hash), now, expires).Scan(&out.PreviewID)
		if err != nil {
			return err
		}
		out.ExpiresAt = stamp(expires)
		record := map[string]any{"site_id": request.SiteID, "address": request.Address, "route_id": request.RouteID, "ttl_seconds": request.TTLSeconds, "connectors": len(request.Connectors),
			"applicable": summary.Applicable, "not_applicable": summary.NotApplicable, "network_wide": summary.NetworkWide, "local_applicable": planned.Local.Applicable, "expires_at": out.ExpiresAt}
		if source != nil {
			record["event_id"], record["event_address_verified"] = source.ID, true
		}
		return s.app.Audit(ctx, tx, actor, "restriction.preview", "restriction_preview", out.PreviewID, record, request.Reason)
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

type snapshot struct {
	ActionID          string  `json:"action_id"`
	ConnectorID       string  `json:"connector_id"`
	Slug              string  `json:"slug"`
	ConnectorVersion  int     `json:"connector_version"`
	Provider          string  `json:"provider"`
	Mode              string  `json:"mode"`
	NetworkWide       bool    `json:"network_wide"`
	State             string  `json:"state"`
	VerificationLevel string  `json:"verification_level"`
	RemoteRef         string  `json:"remote_ref"`
	CheckedAt         *string `json:"checked_at"`
	ExpiresAt         string  `json:"expires_at"`
	RemainingSeconds  int     `json:"remaining_seconds"`
	Attempts          int     `json:"attempts"`
	ErrorCode         string  `json:"error_code"`
	Overdue           bool    `json:"overdue"`
	StartsAt          string  `json:"starts_at,omitempty"`
	Endpoint          string  `json:"endpoint,omitempty"`
}

func (t snapshot) finished() bool {
	return t.State == "revoked" || t.State == "expired" || t.State == "failed"
}

type localView struct {
	State     string `json:"state"`
	StartsAt  string `json:"starts_at"`
	ExpiresAt string `json:"expires_at"`
}

type restrictionSummary struct {
	Targets   int `json:"targets"`
	Confirmed int `json:"confirmed"`
	Pending   int `json:"pending"`
	Failed    int `json:"failed"`
	Overdue   int `json:"overdue"`
	Finished  int `json:"finished"`
}

type restrictionView struct {
	ID               string             `json:"id"`
	SiteID           string             `json:"site_id"`
	PreviewID        string             `json:"preview_id"`
	Address          string             `json:"address"`
	Scope            waf.Scope          `json:"scope"`
	RouteID          string             `json:"route_id"`
	Reason           string             `json:"reason"`
	State            string             `json:"state"`
	NetworkWide      bool               `json:"network_wide"`
	LocalID          string             `json:"local_id"`
	ExpiresAt        string             `json:"expires_at"`
	RemainingSeconds int                `json:"remaining_seconds"`
	CreatedBy        string             `json:"created_by"`
	ApprovedBy       string             `json:"approved_by"`
	CreatedAt        string             `json:"created_at"`
	UpdatedAt        string             `json:"updated_at"`
	RevokeReason     string             `json:"revoke_reason"`
	RevokedBy        *string            `json:"revoked_by"`
	Local            *localView         `json:"local"`
	Targets          []snapshot         `json:"targets"`
	Summary          restrictionSummary `json:"summary"`
	Stale            bool               `json:"stale"`
	StaleReason      string             `json:"stale_reason,omitempty"`
	EventID          string             `json:"event_id,omitempty"`
}

type restriction struct {
	ID           string
	SiteID       string
	PreviewID    string
	Address      string
	Scope        waf.Scope
	RouteID      string
	Reason       string
	State        string
	LocalID      string
	Entries      []snapshot
	ExpiresAt    time.Time
	CreatedBy    string
	ApprovedBy   string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	RevokeReason string
	RevokedBy    *string
	EventID      string
}

func (m restriction) terminal() bool {
	return m.State == rowRevoked || m.State == rowExpired || m.State == rowFailed
}

func remaining(at, now time.Time) int {
	if left := at.Sub(now); left > 0 {
		return int(left / time.Second)
	}
	return 0
}

func (m restriction) view(now time.Time, stale string) restrictionView {
	out := restrictionView{ID: m.ID, SiteID: m.SiteID, PreviewID: m.PreviewID, Address: m.Address, Scope: m.Scope, RouteID: m.RouteID, Reason: m.Reason, State: m.State, LocalID: m.LocalID,
		ExpiresAt: stamp(m.ExpiresAt), CreatedBy: m.CreatedBy, ApprovedBy: m.ApprovedBy, CreatedAt: stamp(m.CreatedAt), UpdatedAt: stamp(m.UpdatedAt), RevokeReason: m.RevokeReason, RevokedBy: m.RevokedBy,
		Targets: []snapshot{}, Stale: stale != "", StaleReason: stale, EventID: m.EventID}
	if !m.terminal() {
		out.RemainingSeconds = remaining(m.ExpiresAt, now)
	}
	for _, entry := range m.Entries {
		if entry.Provider == localProvider {
			out.Local = &localView{State: entry.State, StartsAt: entry.StartsAt, ExpiresAt: entry.ExpiresAt}
			continue
		}
		entry.StartsAt, entry.RemainingSeconds = "", 0
		if !entry.finished() && !m.terminal() {
			ends, err := time.Parse(time.RFC3339, entry.ExpiresAt)
			if err != nil {
				ends = m.ExpiresAt
			}
			entry.RemainingSeconds = remaining(ends, now)
		}
		out.Targets = append(out.Targets, entry)
		out.NetworkWide = out.NetworkWide || entry.NetworkWide
		out.Summary.Targets++
		switch entry.State {
		case "confirmed":
			out.Summary.Confirmed++
		case "pending", "submitted", "revoking":
			out.Summary.Pending++
		case "failed":
			out.Summary.Failed++
		case "revoked", "expired":
			out.Summary.Finished++
		}
		if entry.Overdue {
			out.Summary.Overdue++
		}
	}
	return out
}

const restrictionQuery = `SELECT m.id::text, m.site_id::text, m.preview_id::text, host(m.address), m.scope, m.route_id, m.reason, m.state, m.local_id, m.actions, m.expires_at,
		m.created_by::text, m.approved_by::text, m.created_at, m.updated_at, m.revoke_reason, m.revoked_by::text,
		coalesce((SELECT p.request->>'event_id' FROM waf.restriction_previews p WHERE p.id = m.preview_id AND p.org_id = m.org_id), '')
	FROM waf.managed_restrictions m JOIN waf.sites s ON s.id = m.site_id AND s.org_id = m.org_id
	WHERE ($1 = '' OR s.environment_id = nullif($1, '')::uuid)`

func scanRestriction(row pgx.Row) (restriction, error) {
	var m restriction
	var scope, entries []byte
	err := row.Scan(&m.ID, &m.SiteID, &m.PreviewID, &m.Address, &scope, &m.RouteID, &m.Reason, &m.State, &m.LocalID, &entries, &m.ExpiresAt,
		&m.CreatedBy, &m.ApprovedBy, &m.CreatedAt, &m.UpdatedAt, &m.RevokeReason, &m.RevokedBy, &m.EventID)
	if err != nil {
		return m, err
	}
	if addr, err := netip.ParseAddr(m.Address); err == nil {
		m.Address = addr.String()
	}
	if err := json.Unmarshal(scope, &m.Scope); err != nil {
		return m, err
	}
	return m, json.Unmarshal(entries, &m.Entries)
}

func (s *service) restriction(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string, lock bool) (restriction, error) {
	query := restrictionQuery + " AND m.id = $2"
	if lock {
		query += " FOR UPDATE OF m"
	}
	m, err := scanRestriction(tx.QueryRow(ctx, query, actor.Environment, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return m, reject(http.StatusNotFound, "RESTRICTION_UNKNOWN")
	}
	return m, err
}

type approvedAction struct {
	ActionID    string `json:"action_id"`
	ConnectorID string `json:"connector_id"`
	Slug        string `json:"slug"`
	Provider    string `json:"provider"`
}

type rejectedTarget struct {
	ConnectorID string `json:"connector_id"`
	Slug        string `json:"slug"`
	Provider    string `json:"provider"`
	Code        string `json:"code"`
}

type approvalView struct {
	RestrictionID string           `json:"restriction_id"`
	LocalID       string           `json:"local_id"`
	State         string           `json:"state"`
	ExpiresAt     string           `json:"expires_at"`
	Actions       []approvedAction `json:"actions"`
	Rejected      []rejectedTarget `json:"rejected"`
}

func (s *service) approveRestriction(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	previewID, ok := pathID(w, r, "PREVIEW_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		ApprovalToken      *string `json:"approval_token"`
		ConfirmNetworkWide *bool   `json:"confirm_network_wide"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	confirmed := in.ConfirmNetworkWide != nil && *in.ConfirmNetworkWide
	if in.ApprovalToken == nil || *in.ApprovalToken == "" || len(*in.ApprovalToken) > maxTokenLength {
		core.Fail(w, http.StatusBadRequest, "APPROVAL_TOKEN_REQUIRED")
		return
	}
	offered := hex.EncodeToString(authn.HashToken(*in.ApprovalToken))
	ctx := r.Context()
	var request previewRequest
	var commandID string
	out := approvalView{Actions: []approvedAction{}, Rejected: []rejectedTarget{}}
	var expires time.Time
	var entries []snapshot
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var siteID, owner, digest, hash string
		var stored, result []byte
		var deadline time.Time
		var used *time.Time
		err := tx.QueryRow(ctx, `SELECT p.site_id::text, p.actor_id::text, p.digest, p.request, p.result, p.approval_hash, p.expires_at, p.used_at
			FROM waf.restriction_previews p JOIN waf.sites s ON s.id = p.site_id AND s.org_id = p.org_id
			WHERE p.id = $1 AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid) FOR UPDATE OF p`, previewID, actor.Environment).Scan(&siteID, &owner, &digest, &stored, &result, &hash, &deadline, &used)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusNotFound, "PREVIEW_UNKNOWN")
		}
		if err != nil {
			return err
		}
		now := s.app.Now()
		switch {
		case !deadline.After(now):
			return reject(http.StatusGone, "PREVIEW_EXPIRED")
		case used != nil:
			return reject(http.StatusConflict, "PREVIEW_USED")
		case subtle.ConstantTimeCompare([]byte(offered), []byte(hash)) != 1:
			return reject(http.StatusForbidden, "APPROVAL_REJECTED")
		case actor.UserID != owner:
			return reject(http.StatusForbidden, "PREVIEW_NOT_YOURS")
		}
		if err := json.Unmarshal(stored, &request); err != nil {
			return err
		}
		stale := reject(http.StatusConflict, "PREVIEW_STALE")
		current := request
		current.Connectors = make([]selected, 0, len(request.Connectors))
		for _, item := range request.Connectors {
			var state string
			var active *int
			var report []byte
			err := tx.QueryRow(ctx, `SELECT c.state, c.active_version, v.report FROM waf.connectors c
				LEFT JOIN waf.connector_versions v ON v.connector_id = c.id AND v.version = c.active_version
				WHERE c.id = $1 AND c.site_id = $2 FOR SHARE OF c`, item.ID, siteID).Scan(&state, &active, &report)
			if errors.Is(err, pgx.ErrNoRows) {
				return stale
			}
			if err != nil {
				return err
			}
			if state != stateActive || active == nil {
				return stale
			}
			item.Version, item.NetworkWide = *active, unrouted(report)
			current.Connectors = append(current.Connectors, item)
		}
		present, err := current.digest(owner, actor.OrgID)
		if err != nil {
			return err
		}
		if present != digest || request.SiteID != siteID {
			return stale
		}
		var planned plan
		if err := json.Unmarshal(result, &planned); err != nil {
			return err
		}
		unbound := planned.summary().NetworkWide > 0
		if unbound && !confirmed {
			return reject(http.StatusConflict, "NETWORK_WIDE_CONFIRMATION_REQUIRED")
		}
		if unbound && !permitted(actor, core.NetworkWide) {
			return reject(http.StatusForbidden, "PERMISSION_DENIED")
		}
		expires = now.Add(time.Duration(request.TTLSeconds) * time.Second)
		for _, item := range request.Connectors {
			entries = append(entries, snapshot{ConnectorID: item.ID, Slug: item.Slug, ConnectorVersion: item.Version, Provider: item.Provider, Mode: item.Mode, NetworkWide: item.NetworkWide, State: "pending", VerificationLevel: waf.EvidenceNone, ExpiresAt: stamp(expires)})
		}
		scope, err := json.Marshal(request.Scope)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(append([]snapshot{}, entries...))
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO waf.managed_restrictions (org_id, site_id, preview_id, address, scope, route_id, reason, state, actions, expires_at, created_by, approved_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4::inet, $5, $6, $7, 'requested', $8, $9, $10, $11, $12, $12) RETURNING id::text`,
			actor.OrgID, siteID, previewID, request.Address, scope, request.RouteID, request.Reason, encoded, expires, owner, actor.UserID, now).Scan(&out.RestrictionID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.restriction_previews SET used_at = $2 WHERE id = $1", previewID, now); err != nil {
			return err
		}
		payload := map[string]any{"restriction_id": out.RestrictionID, "address": request.Address, "scope": request.Scope, "route_id": request.RouteID, "reason_code": reasonCode,
			"expires_at": stamp(expires), "connectors": request.pointers(), "actor": actor.UserID}
		if commandID, err = s.enqueue(ctx, tx, actor, siteID, actor.UserID, "restriction.apply", payload); err != nil {
			return err
		}
		record := map[string]any{"site_id": siteID, "preview_id": previewID, "address": request.Address, "route_id": request.RouteID, "ttl_seconds": request.TTLSeconds, "connectors": len(request.Connectors),
			"previous_state": "", "state": rowRequested, "expires_at": stamp(expires), "network_wide": unbound}
		return s.app.Audit(ctx, tx, actor, "restriction.approve", "managed_restriction", out.RestrictionID, record, request.Reason)
	})
	if failed(w, err) {
		return
	}
	out.ExpiresAt = stamp(expires)
	raw, err := s.await(ctx, actor.OrgID, commandID)
	ctx = context.WithoutCancel(ctx)
	if err == nil {
		err = s.applied(ctx, actor, raw, entries, &out)
	}
	if err != nil {
		var known *problem
		if errors.As(err, &known) && known.status >= http.StatusBadGateway {
			if conclude := s.conclude(ctx, actor, out.RestrictionID, rowFailed, "", entries); conclude != nil {
				err = conclude
			}
		}
		failed(w, extend(err, "restriction_id", out.RestrictionID))
		return
	}
	core.JSON(w, http.StatusAccepted, out)
}

func (s *service) conclude(ctx context.Context, actor *core.Actor, id, state, localID string, entries []snapshot) error {
	encoded, err := json.Marshal(append([]snapshot{}, entries...))
	if err != nil {
		return err
	}
	return s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.managed_restrictions SET state = $2, local_id = $3, actions = $4, updated_at = $5 WHERE id = $1 AND state = 'requested'", id, state, localID, encoded, s.app.Now())
		return err
	})
}

func (s *service) applied(ctx context.Context, actor *core.Actor, raw []byte, entries []snapshot, out *approvalView) error {
	var answer struct {
		LocalID string `json:"local_id"`
		Actions []struct {
			ActionID    string `json:"action_id"`
			ConnectorID string `json:"connector_id"`
		} `json:"actions"`
		Rejected []struct {
			ConnectorID string `json:"connector_id"`
			Code        string `json:"code"`
		} `json:"rejected"`
	}
	if err := exact(raw, &answer); err != nil {
		return err
	}
	if !actionShape.MatchString(answer.LocalID) {
		return reject(http.StatusBadGateway, codeInvalid)
	}
	accepted := 0
	for index := range entries {
		entry := &entries[index]
		for _, action := range answer.Actions {
			if action.ConnectorID == entry.Slug && entry.ActionID == "" && actionShape.MatchString(action.ActionID) {
				entry.ActionID = action.ActionID
			}
		}
		if entry.ActionID != "" {
			accepted++
			out.Actions = append(out.Actions, approvedAction{ActionID: entry.ActionID, ConnectorID: entry.ConnectorID, Slug: entry.Slug, Provider: entry.Provider})
			continue
		}
		entry.State, entry.ErrorCode = "failed", notReported
		for _, refused := range answer.Rejected {
			if refused.ConnectorID != entry.Slug {
				continue
			}
			entry.ErrorCode = rejectedDefault
			if machineCode.MatchString(refused.Code) {
				entry.ErrorCode = refused.Code
			}
		}
		out.Rejected = append(out.Rejected, rejectedTarget{ConnectorID: entry.ConnectorID, Slug: entry.Slug, Provider: entry.Provider, Code: entry.ErrorCode})
	}
	out.LocalID, out.State = answer.LocalID, rowActive
	if accepted != len(entries) {
		out.State = rowPartial
	}
	stored := append([]snapshot{}, entries...)
	stored = append(stored, snapshot{ActionID: answer.LocalID, Provider: localProvider, State: "active", StartsAt: stamp(s.app.Now()), ExpiresAt: out.ExpiresAt})
	return s.conclude(ctx, actor, out.RestrictionID, out.State, answer.LocalID, stored)
}

func (s *service) listRestrictions(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	limit, ok := limitOf(w, r)
	if !ok {
		return
	}
	siteID, filtered := r.URL.Query().Get("site_id"), r.URL.Query().Has("site_id")
	ctx := r.Context()
	out := []restrictionView{}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		if filtered {
			if _, err := s.site(ctx, tx, actor, siteID); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, restrictionQuery+" AND ($2 = '' OR m.site_id = nullif($2, '')::uuid) ORDER BY m.created_at DESC, m.id DESC LIMIT $3", actor.Environment, siteID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		now := s.app.Now()
		for rows.Next() {
			m, err := scanRestriction(rows)
			if err != nil {
				return err
			}
			stale := snapshotReason
			if m.terminal() {
				stale = ""
			}
			out = append(out, m.view(now, stale))
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, map[string]any{"restrictions": out})
}

type liveAction struct {
	ActionID          string `json:"action_id"`
	ConnectorID       string `json:"connector_id"`
	Mode              string `json:"mode"`
	State             string `json:"state"`
	VerificationLevel string `json:"verification_level"`
	RemoteRef         string `json:"remote_ref"`
	CheckedAt         string `json:"checked_at"`
	ExpiresAt         string `json:"expires_at"`
	Attempts          int    `json:"attempts"`
	ErrorCode         string `json:"error_code"`
	Overdue           bool   `json:"overdue"`
	Endpoint          string `json:"endpoint"`
}

type liveAnswer struct {
	Local *struct {
		State     string `json:"state"`
		StartsAt  string `json:"starts_at"`
		ExpiresAt string `json:"expires_at"`
	} `json:"local"`
	Actions []liveAction `json:"actions"`
}

func moment(value string) (string, bool) {
	if value == "" {
		return "", true
	}
	at, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return "", false
	}
	return stamp(at), true
}

func liveOf(raw []byte) (liveAnswer, error) {
	var out liveAnswer
	if err := exact(raw, &out); err != nil {
		return out, err
	}
	invalid := reject(http.StatusBadGateway, codeInvalid)
	if out.Local != nil {
		starts, started := moment(out.Local.StartsAt)
		ends, ended := moment(out.Local.ExpiresAt)
		if !localStates[out.Local.State] || !started || !ended {
			return out, invalid
		}
		out.Local.StartsAt, out.Local.ExpiresAt = starts, ends
	}
	for index := range out.Actions {
		action := &out.Actions[index]
		checked, seen := moment(action.CheckedAt)
		ends, ended := moment(action.ExpiresAt)
		if !actionStates[action.State] || !evidence[action.VerificationLevel] || !seen || !ended || action.Attempts < 0 {
			return out, invalid
		}
		action.CheckedAt, action.ExpiresAt = checked, ends
		if !machineCode.MatchString(action.ErrorCode) {
			action.ErrorCode = ""
		}
		if !remoteShape.MatchString(action.RemoteRef) {
			action.RemoteRef = ""
		}
		if !endpoints[action.Endpoint] {
			action.Endpoint = ""
		}
	}
	return out, nil
}

func (m *restriction) merge(live liveAnswer) {
	localSeen := false
	for index := range m.Entries {
		entry := &m.Entries[index]
		if entry.Provider == localProvider {
			localSeen = true
			if live.Local != nil {
				entry.State = live.Local.State
				if live.Local.StartsAt != "" {
					entry.StartsAt = live.Local.StartsAt
				}
				if live.Local.ExpiresAt != "" {
					entry.ExpiresAt = live.Local.ExpiresAt
				}
			}
			continue
		}
		for _, action := range live.Actions {
			if action.ActionID == "" || action.ActionID != entry.ActionID && (entry.ActionID != "" || action.ConnectorID != entry.Slug) {
				continue
			}
			entry.ActionID, entry.State, entry.VerificationLevel, entry.RemoteRef = action.ActionID, action.State, action.VerificationLevel, action.RemoteRef
			entry.Attempts, entry.ErrorCode, entry.Overdue, entry.CheckedAt = action.Attempts, action.ErrorCode, action.Overdue, nil
			if action.CheckedAt != "" {
				checked := action.CheckedAt
				entry.CheckedAt = &checked
			}
			if action.ExpiresAt != "" {
				entry.ExpiresAt = action.ExpiresAt
			}
			if entry.Mode == "" {
				entry.Mode = action.Mode
			}
			if action.Endpoint != "" {
				entry.Endpoint = action.Endpoint
			}
			break
		}
	}
	if !localSeen && live.Local != nil {
		m.Entries = append(m.Entries, snapshot{ActionID: m.LocalID, Provider: localProvider, State: live.Local.State, StartsAt: live.Local.StartsAt, ExpiresAt: live.Local.ExpiresAt})
	}
}

func (m *restriction) advance(now time.Time) {
	local, done, broken := "", true, false
	for _, entry := range m.Entries {
		if entry.Provider == localProvider {
			local = entry.State
			continue
		}
		if !entry.finished() || entry.Overdue {
			done = false
		}
		if entry.State == "failed" {
			broken = true
		}
	}
	switch m.State {
	case rowRevoking:
		if done && local != "active" && local != "" {
			m.State = rowRevoked
		}
	case rowActive, rowPartial, rowRequested:
		switch {
		case local == "revoked" && done:
			m.State = rowRevoked
		case local == "expired" && done, local == "" && done && !m.ExpiresAt.After(now):
			m.State = rowExpired
		case local == "active" && broken:
			m.State = rowPartial
		case local == "active":
			m.State = rowActive
		}
	}
}

func (s *service) getRestriction(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "RESTRICTION_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	var stored restriction
	var commandID, stale string
	note := func(err error) error {
		var known *problem
		if errors.As(err, &known) && known.status >= http.StatusBadGateway {
			stale = known.code
			return nil
		}
		return err
	}
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var err error
		if stored, err = s.restriction(ctx, tx, actor, id, false); err != nil || stored.terminal() {
			return err
		}
		author, err := s.author(ctx, tx, actor)
		if err != nil {
			return err
		}
		commandID, err = s.enqueue(ctx, tx, actor, stored.SiteID, author, "restriction.get", map[string]any{"restriction_id": stored.ID, "local_id": stored.LocalID})
		return note(err)
	})
	if failed(w, err) {
		return
	}
	if commandID == "" {
		core.JSON(w, http.StatusOK, stored.view(s.app.Now(), stale))
		return
	}
	var live liveAnswer
	raw, err := s.await(ctx, actor.OrgID, commandID)
	if err == nil {
		live, err = liveOf(raw)
	}
	if failed(w, note(err)) {
		return
	}
	if stale != "" {
		core.JSON(w, http.StatusOK, stored.view(s.app.Now(), stale))
		return
	}
	ctx = context.WithoutCancel(ctx)
	var out restrictionView
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		current, err := s.restriction(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		now := s.app.Now()
		if !current.terminal() {
			current.merge(live)
			current.advance(now)
			encoded, err := json.Marshal(current.Entries)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "UPDATE waf.managed_restrictions SET state = $2, actions = $3, updated_at = $4 WHERE id = $1", id, current.State, encoded, now); err != nil {
				return err
			}
			current.UpdatedAt = now
		}
		out = current.view(now, "")
		return nil
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

type receipt struct {
	ActionID  string `json:"action_id"`
	ReceiptID string `json:"receipt_id"`
	Status    string `json:"status"`
}

type revocation struct {
	RestrictionID string    `json:"restriction_id"`
	OperationID   string    `json:"operation_id"`
	State         string    `json:"state"`
	Receipts      []receipt `json:"receipts"`
}

func (s *service) revokeRestriction(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "RESTRICTION_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Reason      *string `json:"reason"`
		OperationID *string `json:"operation_id"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	reason, valid := reasonOf(in.Reason)
	if !valid {
		core.Fail(w, http.StatusBadRequest, "REASON_INVALID")
		return
	}
	out := revocation{RestrictionID: id, OperationID: ids.NewAt("op_", s.app.Now()), Receipts: []receipt{}}
	if in.OperationID != nil {
		if out.OperationID = *in.OperationID; !operationID.MatchString(out.OperationID) {
			core.Fail(w, http.StatusBadRequest, "OPERATION_INVALID")
			return
		}
	}
	ctx := r.Context()
	var commandID, author string
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		m, err := s.restriction(ctx, tx, actor, id, false)
		if err != nil {
			return err
		}
		if m.State == rowRevoked || m.State == rowExpired {
			return reject(http.StatusConflict, "RESTRICTION_FINISHED")
		}
		if author, err = s.author(ctx, tx, actor); err != nil {
			return err
		}
		payload := map[string]any{"restriction_id": m.ID, "local_id": m.LocalID, "operation_id": out.OperationID, "reason": reason, "actor": author}
		commandID, err = s.enqueue(ctx, tx, actor, m.SiteID, author, "restriction.revoke", payload)
		return err
	})
	var raw json.RawMessage
	if err == nil {
		raw, err = s.await(ctx, actor.OrgID, commandID)
	}
	var answer struct {
		Receipts []receipt `json:"receipts"`
	}
	if err == nil {
		err = exact(raw, &answer)
	}
	for _, item := range answer.Receipts {
		if err == nil && (!actionShape.MatchString(item.ActionID) || !actionShape.MatchString(item.ReceiptID) || len(item.Status) > 40) {
			err = reject(http.StatusBadGateway, codeInvalid)
		}
		if err == nil && strings.EqualFold(item.Status, "conflict") {
			err = reject(http.StatusConflict, "OPERATION_CONFLICT")
		}
	}
	var known *problem
	if errors.As(err, &known) && (known.status >= http.StatusBadGateway || known.code == "OPERATION_CONFLICT") {
		err = extend(err, "operation_id", out.OperationID)
	}
	if failed(w, err) {
		return
	}
	out.Receipts = append(out.Receipts, answer.Receipts...)
	ctx = context.WithoutCancel(ctx)
	err = s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		m, err := s.restriction(ctx, tx, actor, id, true)
		if err != nil {
			return err
		}
		out.State = m.State
		if m.State == rowRevoking || m.State == rowRevoked || m.State == rowExpired {
			return nil
		}
		out.State = rowRevoking
		if _, err := tx.Exec(ctx, "UPDATE waf.managed_restrictions SET state = 'revoking', revoke_reason = $2, revoked_by = $3, updated_at = $4 WHERE id = $1", id, reason, author, s.app.Now()); err != nil {
			return err
		}
		record := map[string]any{"site_id": m.SiteID, "address": m.Address, "previous_state": m.State, "state": rowRevoking, "operation_id": out.OperationID, "receipts": len(out.Receipts)}
		return s.app.Audit(ctx, tx, actor, "restriction.revoke", "managed_restriction", id, record, reason)
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusAccepted, out)
}
