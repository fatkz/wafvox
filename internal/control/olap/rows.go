package olap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"regexp"
	"time"

	"wafcore/internal/usagewire"
)

const (
	TableEvents  = "events"
	TableMinutes = "usage_minutes"
	stampLayout  = "2006-01-02 15:04:05.000"
	minuteLayout = "2006-01-02 15:04:05"
)

var (
	tenantPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tables        = map[string]bool{TableEvents: true, TableMinutes: true}
)

type Event struct {
	OrgID         string
	EnvironmentID string
	SiteID        string
	AgentID       string
	RequestID     string
	DecisionID    string
	RouteID       string
	PolicyVersion string
	Mode          string
	Action        string
	WouldAction   string
	Origin        string
	Severity      string
	ReasonCode    string
	RuleID        string
	Field         string
	HTTPStatus    int
	ClientAddress string
	SessionRef    string
	SubjectRef    string
	At            time.Time
	ReceivedAt    time.Time
}

type Minute struct {
	OrgID         string
	EnvironmentID string
	SiteID        string
	AgentID       string
	ReceivedAt    time.Time
	Record        usagewire.Minute
}

type eventRow struct {
	EventID       string `json:"event_id"`
	OrgID         string `json:"org_id"`
	EnvironmentID string `json:"environment_id"`
	SiteID        string `json:"site_id"`
	AgentID       string `json:"agent_id"`
	RequestID     string `json:"request_id"`
	DecisionID    string `json:"decision_id"`
	RouteID       string `json:"route_id"`
	PolicyVersion string `json:"policy_version"`
	Mode          string `json:"mode"`
	Action        string `json:"action"`
	WouldAction   string `json:"would_action"`
	Origin        string `json:"origin"`
	Severity      string `json:"severity"`
	ReasonCode    string `json:"reason_code"`
	RuleID        string `json:"rule_id"`
	Field         string `json:"field"`
	HTTPStatus    int    `json:"http_status"`
	ClientNetwork string `json:"client_network"`
	SessionRef    string `json:"session_ref"`
	SubjectRef    string `json:"subject_ref"`
	At            string `json:"at"`
	ReceivedAt    string `json:"received_at"`
	Late          uint8  `json:"late"`
}

type minuteRow struct {
	RecordID                string   `json:"record_id"`
	OrgID                   string   `json:"org_id"`
	EnvironmentID           string   `json:"environment_id"`
	SiteID                  string   `json:"site_id"`
	AgentID                 string   `json:"agent_id"`
	Epoch                   string   `json:"epoch"`
	Seq                     uint64   `json:"seq"`
	Minute                  string   `json:"minute"`
	PolicyVersion           string   `json:"policy_version"`
	Allowed                 uint64   `json:"allowed"`
	Observed                uint64   `json:"observed"`
	BlockedValidation       uint64   `json:"blocked_validation"`
	BlockedSecurity         uint64   `json:"blocked_security"`
	BlockedPolicy           uint64   `json:"blocked_policy"`
	BlockedRestriction      uint64   `json:"blocked_restriction"`
	Unavailable             uint64   `json:"unavailable"`
	Forwarded               uint64   `json:"forwarded"`
	OriginFailed            uint64   `json:"origin_failed"`
	ResponseHeld            uint64   `json:"response_held"`
	Deferred                uint64   `json:"deferred_forwards"`
	Decisions               uint64   `json:"decisions"`
	DroppedEvents           uint64   `json:"dropped_events"`
	DroppedSamples          uint64   `json:"dropped_samples"`
	EngineCells             []uint64 `json:"engine_cells"`
	EngineSumNS             uint64   `json:"engine_sum_ns"`
	TotalCells              []uint64 `json:"total_cells"`
	TotalSumNS              uint64   `json:"total_sum_ns"`
	UpstreamCells           []uint64 `json:"upstream_cells"`
	UpstreamSumNS           uint64   `json:"upstream_sum_ns"`
	RouteIDs                []string `json:"routes.route_id"`
	RouteAllowed            []uint64 `json:"routes.allowed"`
	RouteObserved           []uint64 `json:"routes.observed"`
	RouteBlockedValidation  []uint64 `json:"routes.blocked_validation"`
	RouteBlockedSecurity    []uint64 `json:"routes.blocked_security"`
	RouteBlockedPolicy      []uint64 `json:"routes.blocked_policy"`
	RouteBlockedRestriction []uint64 `json:"routes.blocked_restriction"`
	RouteUnavailable        []uint64 `json:"routes.unavailable"`
	RouteForwarded          []uint64 `json:"routes.forwarded"`
	RouteOriginFailed       []uint64 `json:"routes.origin_failed"`
	RouteResponseHeld       []uint64 `json:"routes.response_held"`
	RouteDeferred           []uint64 `json:"routes.deferred_forwards"`
	ReceivedAt              string   `json:"received_at"`
	Late                    uint8    `json:"late"`
}

type envelope struct {
	Table string          `json:"t"`
	ID    string          `json:"i"`
	Row   json.RawMessage `json:"r"`
}

func digestID(parts ...string) string {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write([]byte(part))
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil)[:16])
}

func EventID(org, agent, request string) string {
	return digestID("event", org, agent, request)
}

func MinuteID(org, agent, epoch string, seq uint64) string {
	return digestID("minute", org, agent, epoch, uintText(seq))
}

func uintText(value uint64) string {
	data, _ := json.Marshal(value)
	return string(data)
}

func MaskAddress(value string) string {
	if value == "" {
		return ""
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return ""
		}
		addr = prefix.Addr()
	}
	addr = addr.Unmap().WithZone("")
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	masked, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return masked.String()
}

func tenantScoped(ids ...string) bool {
	for _, id := range ids {
		if !tenantPattern.MatchString(id) {
			return false
		}
	}
	return true
}

func lateFlag(late bool) uint8 {
	if late {
		return 1
	}
	return 0
}

func cells(values []uint64) []uint64 {
	if values == nil {
		return []uint64{}
	}
	return values
}

func seal(table, id string, row any, late bool) (buffered, bool) {
	data, err := json.Marshal(row)
	if err != nil {
		return buffered{}, false
	}
	payload, err := json.Marshal(envelope{Table: table, ID: id, Row: data})
	if err != nil || len(payload) > maxRecordBytes {
		return buffered{}, false
	}
	return buffered{id: id, frame: frame(payload), late: late}, true
}

func (e Event) prepare(lateAfter time.Duration) (buffered, bool) {
	if !tenantScoped(e.OrgID, e.EnvironmentID, e.SiteID, e.AgentID) || e.RequestID == "" || e.At.IsZero() || e.ReceivedAt.IsZero() {
		return buffered{}, false
	}
	id := EventID(e.OrgID, e.AgentID, e.RequestID)
	late := e.ReceivedAt.Sub(e.At) > lateAfter
	return seal(TableEvents, id, eventRow{
		EventID: id, OrgID: e.OrgID, EnvironmentID: e.EnvironmentID, SiteID: e.SiteID, AgentID: e.AgentID,
		RequestID: e.RequestID, DecisionID: e.DecisionID, RouteID: e.RouteID, PolicyVersion: e.PolicyVersion,
		Mode: e.Mode, Action: e.Action, WouldAction: e.WouldAction, Origin: e.Origin, Severity: e.Severity,
		ReasonCode: e.ReasonCode, RuleID: e.RuleID, Field: e.Field, HTTPStatus: e.HTTPStatus,
		ClientNetwork: MaskAddress(e.ClientAddress), SessionRef: e.SessionRef, SubjectRef: e.SubjectRef,
		At: e.At.UTC().Format(stampLayout), ReceivedAt: e.ReceivedAt.UTC().Format(stampLayout),
		Late: lateFlag(late),
	}, late)
}

func (m Minute) prepare(lateAfter time.Duration) (buffered, bool) {
	r := m.Record
	if !tenantScoped(m.OrgID, m.EnvironmentID, m.SiteID, m.AgentID) || r.Epoch == "" || r.Seq == 0 || r.Minute.IsZero() || m.ReceivedAt.IsZero() {
		return buffered{}, false
	}
	id := MinuteID(m.OrgID, m.AgentID, r.Epoch, r.Seq)
	late := m.ReceivedAt.Sub(r.Minute.Add(time.Minute)) > lateAfter
	row := minuteRow{
		RecordID: id, OrgID: m.OrgID, EnvironmentID: m.EnvironmentID, SiteID: m.SiteID, AgentID: m.AgentID,
		Epoch: r.Epoch, Seq: r.Seq, Minute: r.Minute.UTC().Format(minuteLayout), PolicyVersion: r.PolicyVersion,
		Allowed: r.Totals.Allowed, Observed: r.Totals.Observed, BlockedValidation: r.Totals.BlockedValidation,
		BlockedSecurity: r.Totals.BlockedSecurity, BlockedPolicy: r.Totals.BlockedPolicy, BlockedRestriction: r.Totals.BlockedRestriction,
		Unavailable: r.Totals.Unavailable, Forwarded: r.Totals.Forwarded, OriginFailed: r.Totals.OriginFailed,
		ResponseHeld: r.Totals.ResponseHeld, Deferred: r.Totals.Deferred, Decisions: r.Decisions,
		DroppedEvents: r.Dropped.Events, DroppedSamples: r.Dropped.Samples,
		EngineCells: cells(r.Engine.Cells), EngineSumNS: r.Engine.SumNS,
		TotalCells: cells(r.Total.Cells), TotalSumNS: r.Total.SumNS,
		UpstreamCells: cells(r.Upstream.Cells), UpstreamSumNS: r.Upstream.SumNS,
		ReceivedAt: m.ReceivedAt.UTC().Format(stampLayout),
		Late:       lateFlag(late),
	}
	count := len(r.Routes)
	row.RouteIDs = make([]string, 0, count)
	columns := []*[]uint64{
		&row.RouteAllowed, &row.RouteObserved, &row.RouteBlockedValidation, &row.RouteBlockedSecurity, &row.RouteBlockedPolicy,
		&row.RouteBlockedRestriction, &row.RouteUnavailable, &row.RouteForwarded, &row.RouteOriginFailed, &row.RouteResponseHeld, &row.RouteDeferred,
	}
	for _, column := range columns {
		*column = make([]uint64, 0, count)
	}
	for _, route := range r.Routes {
		row.RouteIDs = append(row.RouteIDs, route.RouteID)
		values := []uint64{
			route.Allowed, route.Observed, route.BlockedValidation, route.BlockedSecurity, route.BlockedPolicy,
			route.BlockedRestriction, route.Unavailable, route.Forwarded, route.OriginFailed, route.ResponseHeld, route.Deferred,
		}
		for index, column := range columns {
			*column = append(*column, values[index])
		}
	}
	return seal(TableMinutes, id, row, late)
}
