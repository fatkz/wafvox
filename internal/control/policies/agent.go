package policies

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const maxLabelLength = 100

type offer struct {
	Serial   int64  `json:"serial"`
	Label    string `json:"label"`
	Envelope string `json:"envelope,omitempty"`
}

type assignment struct {
	Active *offer `json:"active"`
	Shadow *offer `json:"shadow"`
}

var agentError = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,199}$`)

func token(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for i := range len(value) {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func offered(serial *int64, label *string, envelope []byte) *offer {
	if serial == nil || label == nil {
		return nil
	}
	return &offer{Serial: *serial, Label: *label, Envelope: string(envelope)}
}

const assignmentQuery = `SELECT a.serial, a.label, CASE WHEN a.serial = $3 THEN NULL ELSE a.envelope END,
		h.serial, h.label, CASE WHEN h.serial = $4 THEN NULL ELSE h.envelope END
	FROM waf.policy_rollout r
	LEFT JOIN waf.policy_versions a ON a.org_id = r.org_id AND a.site_id = r.site_id AND a.id = CASE
		WHEN r.canary_version IS NOT NULL AND EXISTS (SELECT 1 FROM waf.policy_canary_agents c WHERE c.site_id = r.site_id AND c.agent_id = $2)
		THEN r.canary_version ELSE r.active_version END
	LEFT JOIN waf.policy_versions h ON h.org_id = r.org_id AND h.site_id = r.site_id AND h.id = r.shadow_version
	WHERE r.site_id = $1`

func (s *service) sync(w http.ResponseWriter, r *http.Request, identity *core.AgentIdentity) {
	var in struct {
		AppliedSerial *int64  `json:"applied_serial"`
		AppliedLabel  *string `json:"applied_label"`
		ShadowSerial  *int64  `json:"shadow_serial"`
		Error         *string `json:"error"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	var shadow int64
	if in.ShadowSerial != nil {
		shadow = *in.ShadowSerial
	}
	if in.AppliedSerial == nil || *in.AppliedSerial < 0 || shadow < 0 {
		core.Fail(w, http.StatusBadRequest, "SERIAL_INVALID")
		return
	}
	if in.AppliedLabel == nil || !token(*in.AppliedLabel, maxLabelLength) {
		core.Fail(w, http.StatusBadRequest, "LABEL_INVALID")
		return
	}
	failure := ""
	if in.Error != nil {
		failure = *in.Error
	}
	if failure != "" && !agentError.MatchString(failure) {
		core.Fail(w, http.StatusBadRequest, "ERROR_INVALID")
		return
	}
	ctx := r.Context()
	var out assignment
	err := s.app.AsAgent(ctx, identity, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.agents SET policy_serial = $1, policy_version = $2, policy_error = $3 WHERE id = $4 AND site_id = $5 AND status = 'active'",
			*in.AppliedSerial, *in.AppliedLabel, failure, identity.AgentID, identity.SiteID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return reject(http.StatusForbidden, "AGENT_CERTIFICATE_REJECTED")
		}
		var activeSerial, shadowSerial *int64
		var activeLabel, shadowLabel *string
		var activeEnvelope, shadowEnvelope []byte
		err = tx.QueryRow(ctx, assignmentQuery, identity.SiteID, identity.AgentID, *in.AppliedSerial, shadow).
			Scan(&activeSerial, &activeLabel, &activeEnvelope, &shadowSerial, &shadowLabel, &shadowEnvelope)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Active, out.Shadow = offered(activeSerial, activeLabel, activeEnvelope), offered(shadowSerial, shadowLabel, shadowEnvelope)
		return nil
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}
