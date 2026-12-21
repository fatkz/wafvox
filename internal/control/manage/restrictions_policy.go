package manage

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/waf/registry"
)

var endpoints = map[string]bool{"": true, registry.EndpointProvider: true, registry.EndpointOverride: true, registry.EndpointCustom: true}

func (a automation) wire() map[string]any {
	return map[string]any{
		"enabled": a.Enabled, "max_new_per_minute": a.MaxNewPerMinute, "exceptions": a.Exceptions,
		"severity": a.Severity, "window_seconds": a.WindowSeconds, "threshold": a.Threshold, "distinct_signals": a.DistinctSignals, "ttl_seconds": a.TTLSeconds,
	}
}

type eventBinding struct {
	ID         string `json:"id"`
	At         string `json:"at"`
	Address    string `json:"address"`
	RouteID    string `json:"route_id"`
	Action     string `json:"action"`
	ReasonCode string `json:"reason_code"`
}

func (s *service) bindEvent(ctx context.Context, tx pgx.Tx, actor *core.Actor, request *previewRequest) (*eventBinding, error) {
	unknown := reject(http.StatusNotFound, "EVENT_UNKNOWN")
	id, err := strconv.ParseInt(request.EventID, 10, 64)
	if err != nil || id < 1 {
		return nil, unknown
	}
	out := &eventBinding{ID: strconv.FormatInt(id, 10)}
	var siteID string
	var at time.Time
	err = tx.QueryRow(ctx, "SELECT site_id::text, route_id, coalesce(host(client_address), ''), action, reason_code, at FROM waf.events WHERE org_id = $1::uuid AND id = $2", actor.OrgID, id).
		Scan(&siteID, &out.RouteID, &out.Address, &out.Action, &out.ReasonCode, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, unknown
	}
	if err != nil {
		return nil, err
	}
	if siteID != request.SiteID {
		return nil, unknown
	}
	mismatch := reject(http.StatusConflict, "EVENT_MISMATCH")
	if request.Address != "" {
		typed, err := netip.ParseAddr(request.Address)
		parsed, _ := netip.ParseAddr(out.Address)
		if err != nil || typed.Unmap() != parsed.Unmap() {
			return nil, mismatch
		}
	}
	if request.RouteID != "" && request.RouteID != out.RouteID {
		return nil, mismatch
	}
	verified, routed := routable(out.Address)
	if !routed {
		return nil, reject(http.StatusConflict, "EVENT_ADDRESS_UNVERIFIED")
	}
	out.Address, out.At = verified.String(), stamp(at)
	if !routeShape.MatchString(out.RouteID) {
		return nil, reject(http.StatusConflict, "EVENT_ROUTE_UNKNOWN")
	}
	request.Address, request.RouteID = out.Address, out.RouteID
	return out, nil
}
