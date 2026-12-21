package events

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

type eventInput struct {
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
	ClientAddress string `json:"client_address"`
	SessionRef    string `json:"session_ref"`
	SubjectRef    string `json:"subject_ref"`
	At            string `json:"at"`
}

type batchInput struct {
	Events []eventInput `json:"events"`
}

type batchColumns struct {
	request, decision, route, policy, mode, action, would, origin, severity, reason, rule, field, client, session, subject []string
	status                                                                                                                 []int32
	at                                                                                                                     []time.Time
}

func (b *batchColumns) add(e eventInput, now time.Time) bool {
	if !idPattern.MatchString(e.RequestID) || !idPattern.MatchString(e.DecisionID) || !plain(e.RouteID, 1, 100) || !plain(e.PolicyVersion, 0, 100) {
		return false
	}
	if !modes[e.Mode] || !actions[e.Action] || !actions[e.WouldAction] || !originPattern.MatchString(e.Origin) || !severities[e.Severity] || !reasonPattern.MatchString(e.ReasonCode) {
		return false
	}
	if !plain(e.RuleID, 0, 200) || !plain(e.Field, 0, 200) || e.HTTPStatus < 100 || e.HTTPStatus > 599 {
		return false
	}
	if e.SessionRef != "" && !refPattern.MatchString(e.SessionRef) || e.SubjectRef != "" && !refPattern.MatchString(e.SubjectRef) {
		return false
	}
	client := ""
	if e.ClientAddress != "" {
		parsed, ok := address(e.ClientAddress)
		if !ok {
			return false
		}
		client = parsed
	}
	at, err := time.Parse(time.RFC3339, e.At)
	if err != nil || at.After(now.Add(futureSkew)) || at.Before(now.Add(-maxEventAge)) {
		return false
	}
	b.request, b.decision, b.route, b.policy = append(b.request, e.RequestID), append(b.decision, e.DecisionID), append(b.route, e.RouteID), append(b.policy, e.PolicyVersion)
	b.mode, b.action, b.would, b.origin = append(b.mode, e.Mode), append(b.action, e.Action), append(b.would, e.WouldAction), append(b.origin, e.Origin)
	b.severity, b.reason, b.rule, b.field = append(b.severity, e.Severity), append(b.reason, e.ReasonCode), append(b.rule, e.RuleID), append(b.field, e.Field)
	b.client, b.session, b.subject = append(b.client, client), append(b.session, e.SessionRef), append(b.subject, e.SubjectRef)
	b.status, b.at = append(b.status, int32(e.HTTPStatus)), append(b.at, at.UTC())
	return true
}

const insertEvents = `INSERT INTO waf.events (org_id, environment_id, site_id, agent_id, received_at, request_id, decision_id, route_id, policy_version, mode, action, would_action, origin, severity, reason_code, rule_id, field, client_address, session_ref, subject_ref, http_status, at)
SELECT $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::timestamptz, e.request_id, e.decision_id, e.route_id, e.policy_version, e.mode, e.action, e.would_action, e.origin, e.severity, e.reason_code, e.rule_id, e.field, nullif(e.client_address, '')::inet, e.session_ref, e.subject_ref, e.http_status, e.at
FROM unnest($6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[], $20::text[], $21::int4[], $22::timestamptz[])
AS e(request_id, decision_id, route_id, policy_version, mode, action, would_action, origin, severity, reason_code, rule_id, field, client_address, session_ref, subject_ref, http_status, at)
ON CONFLICT (org_id, agent_id, request_id) DO NOTHING`

func (s *service) ingest(w http.ResponseWriter, r *http.Request, agent *core.AgentIdentity) {
	var in batchInput
	if !decodeLarge(w, r, &in) {
		return
	}
	if len(in.Events) < 1 || len(in.Events) > maxBatchEvents {
		core.Fail(w, http.StatusBadRequest, "EVENT_COUNT_INVALID")
		return
	}
	now := s.app.Now()
	var b batchColumns
	for _, e := range in.Events {
		if !b.add(e, now) {
			core.Fail(w, http.StatusBadRequest, "EVENT_INVALID")
			return
		}
	}
	var accepted int64
	err := s.app.AsAgent(r.Context(), agent, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), insertEvents, agent.OrgID, agent.EnvironmentID, agent.SiteID, agent.AgentID, now,
			b.request, b.decision, b.route, b.policy, b.mode, b.action, b.would, b.origin, b.severity, b.reason, b.rule, b.field, b.client, b.session, b.subject, b.status, b.at)
		accepted = tag.RowsAffected()
		return err
	})
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusAccepted, map[string]int64{"accepted": accepted, "duplicates": int64(len(in.Events)) - accepted})
	if accepted > 0 && s.hook != nil {
		records := make([]EventRecord, len(in.Events))
		for index, e := range in.Events {
			at, _ := time.Parse(time.RFC3339, e.At)
			records[index] = EventRecord{RequestID: e.RequestID, DecisionID: e.DecisionID, RouteID: e.RouteID, PolicyVersion: e.PolicyVersion, Mode: e.Mode, Action: e.Action, WouldAction: e.WouldAction, Origin: e.Origin, Severity: e.Severity, ReasonCode: e.ReasonCode, RuleID: e.RuleID, Field: e.Field, ClientAddress: e.ClientAddress, SessionRef: e.SessionRef, SubjectRef: e.SubjectRef, HTTPStatus: e.HTTPStatus, At: at}
		}
		s.hook(agent.OrgID, agent.EnvironmentID, agent.SiteID, agent.AgentID, records, now)
	}
}
