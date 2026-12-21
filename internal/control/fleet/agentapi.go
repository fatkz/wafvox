package fleet

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/enroll"
)

type credential struct {
	AgentID        string `json:"agent_id"`
	OrganizationID string `json:"organization_id"`
	SiteID         string `json:"site_id"`
	EnvironmentID  string `json:"environment_id"`
	Hostname       string `json:"hostname"`
	Certificate    string `json:"certificate"`
	Chain          string `json:"chain"`
	NotAfter       string `json:"not_after"`
}

var healthStates = map[string]bool{"ok": true, "degraded": true, "failing": true}

func (c *credential) attach(issued *enroll.Issued) {
	c.Certificate = string(issued.CertPEM)
	c.Chain = string(issued.ChainPEM)
	c.NotAfter = stamp(issued.NotAfter)
}

func (a *api) issue(csr, agentID string, now time.Time) (*enroll.Issued, error) {
	issued, err := a.deps.Issuer.Issue([]byte(csr), agentID, now)
	if errors.Is(err, enroll.ErrCSR) {
		return nil, reject(http.StatusBadRequest, "CSR_INVALID")
	}
	if err != nil {
		return nil, reject(http.StatusServiceUnavailable, "ISSUER_UNAVAILABLE")
	}
	return issued, nil
}

func storeCertificate(ctx context.Context, tx pgx.Tx, orgID, agentID string, issued *enroll.Issued, now time.Time) error {
	_, err := tx.Exec(ctx, "INSERT INTO waf.agent_certificates (serial, org_id, agent_id, fingerprint, not_before, not_after, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
		issued.Serial, orgID, agentID, issued.Fingerprint, issued.NotBefore, issued.NotAfter, now)
	return err
}

func (a *api) limited(w http.ResponseWriter, r *http.Request, bucket string, window time.Duration, limit int, code string) bool {
	allowed, err := a.app.Attempt(r.Context(), bucket, window, limit)
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
		return true
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, code)
		return true
	}
	return false
}

func (a *api) enrollAgent(w http.ResponseWriter, r *http.Request) {
	if a.deps.Issuer == nil {
		core.Fail(w, http.StatusServiceUnavailable, "ENROLLMENT_UNAVAILABLE")
		return
	}
	if a.limited(w, r, clientBucket("agent-enroll:", r), enrollWindow, enrollLimit, "ENROLL_RATE_LIMITED") {
		return
	}
	var in struct {
		Code    *string `json:"code"`
		CSR     *string `json:"csr"`
		Name    *string `json:"name"`
		Version *string `json:"version"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Code == nil || authn.NormalizeCode(*in.Code) == "" || len(*in.Code) > maxCodeInput {
		core.Fail(w, http.StatusBadRequest, "CODE_INVALID")
		return
	}
	name, ok := label(in.Name)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	version := ""
	if in.Version != nil {
		version = *in.Version
	}
	if !token(version, maxVersionLength) {
		core.Fail(w, http.StatusBadRequest, "VERSION_INVALID")
		return
	}
	if in.CSR == nil || *in.CSR == "" || len(*in.CSR) > enroll.MaxCSRSize {
		core.Fail(w, http.StatusBadRequest, "CSR_INVALID")
		return
	}
	ctx := r.Context()
	now := a.app.Now()
	digest := authn.HashToken(authn.NormalizeCode(*in.Code))
	var out credential
	err := a.app.System(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT agent_id::text, org_id::text, site_id::text, environment_id::text, hostname FROM waf.enrollment_claim($1, $2, $3, $4)", now, digest, name, version).
			Scan(&out.AgentID, &out.OrganizationID, &out.SiteID, &out.EnvironmentID, &out.Hostname)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusForbidden, "ENROLLMENT_REJECTED")
		}
		if err != nil {
			return err
		}
		issued, err := a.issue(*in.CSR, out.AgentID, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "SELECT set_config('waf.org_id', $1, true)", out.OrganizationID); err != nil {
			return err
		}
		out.attach(issued)
		return storeCertificate(ctx, tx, out.OrganizationID, out.AgentID, issued, now)
	})
	if failed(w, err) {
		return
	}
	a.sweep(ctx, out.OrganizationID)
	core.JSON(w, http.StatusCreated, out)
}

func (a *api) renewAgent(w http.ResponseWriter, r *http.Request, identity *core.AgentIdentity) {
	if a.deps.Issuer == nil {
		core.Fail(w, http.StatusServiceUnavailable, "ENROLLMENT_UNAVAILABLE")
		return
	}
	if a.limited(w, r, "agent-renew:"+identity.AgentID, renewWindow, renewLimit, "RENEW_RATE_LIMITED") {
		return
	}
	var in struct {
		CSR *string `json:"csr"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.CSR == nil || *in.CSR == "" || len(*in.CSR) > enroll.MaxCSRSize {
		core.Fail(w, http.StatusBadRequest, "CSR_INVALID")
		return
	}
	ctx := r.Context()
	now := a.app.Now()
	issued, err := a.issue(*in.CSR, identity.AgentID, now)
	if failed(w, err) {
		return
	}
	out := credential{AgentID: identity.AgentID, OrganizationID: identity.OrgID, SiteID: identity.SiteID, EnvironmentID: identity.EnvironmentID}
	out.attach(issued)
	actor := &core.Actor{Kind: "agent", UserID: identity.AgentID, OrgID: identity.OrgID, IP: core.ClientIP(r)}
	err = a.app.AsAgent(ctx, identity, func(tx pgx.Tx) error {
		status := ""
		err := tx.QueryRow(ctx, "SELECT g.status, s.hostname FROM waf.agents g JOIN waf.sites s ON s.id = g.site_id AND s.org_id = g.org_id WHERE g.id = $1 FOR UPDATE OF g", identity.AgentID).Scan(&status, &out.Hostname)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && status != "active" {
			return reject(http.StatusForbidden, "AGENT_CERTIFICATE_REJECTED")
		}
		if err != nil {
			return err
		}
		revoked := false
		err = tx.QueryRow(ctx, "SELECT k.revoked_at IS NOT NULL FROM waf.agent_certificates k WHERE k.serial = $1 AND k.agent_id = $2 FOR UPDATE", identity.Serial, identity.AgentID).Scan(&revoked)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && revoked {
			return reject(http.StatusForbidden, "AGENT_CERTIFICATE_REJECTED")
		}
		if err != nil {
			return err
		}
		if err := storeCertificate(ctx, tx, identity.OrgID, identity.AgentID, issued, now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.agent_certificates SET revoked_at = $1, revoke_reason = 'renewed' WHERE serial = $2 AND agent_id = $3 AND revoked_at IS NULL", now, identity.Serial, identity.AgentID); err != nil {
			return err
		}
		return a.app.Audit(ctx, tx, actor, "agent.renew", "agent", identity.AgentID, map[string]any{"previous_serial": identity.Serial, "serial": issued.Serial, "not_after": stamp(issued.NotAfter)}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

func (a *api) heartbeat(w http.ResponseWriter, r *http.Request, identity *core.AgentIdentity) {
	var in struct {
		Version       *string `json:"version"`
		PolicyVersion *string `json:"policy_version"`
		Health        *string `json:"health"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Health == nil || !healthStates[*in.Health] {
		core.Fail(w, http.StatusBadRequest, "HEALTH_INVALID")
		return
	}
	if in.Version == nil || !token(*in.Version, maxVersionLength) {
		core.Fail(w, http.StatusBadRequest, "VERSION_INVALID")
		return
	}
	if in.PolicyVersion == nil || !token(*in.PolicyVersion, maxPolicyLength) {
		core.Fail(w, http.StatusBadRequest, "POLICY_VERSION_INVALID")
		return
	}
	ctx := r.Context()
	var notBefore time.Time
	err := a.app.AsAgent(ctx, identity, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.agents SET last_seen_at = $1, version = $2, policy_version = $3, health = $4 WHERE id = $5 AND status = 'active'",
			a.app.Now(), *in.Version, *in.PolicyVersion, *in.Health, identity.AgentID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return reject(http.StatusForbidden, "AGENT_CERTIFICATE_REJECTED")
		}
		err = tx.QueryRow(ctx, "SELECT k.not_before FROM waf.agent_certificates k WHERE k.serial = $1 AND k.agent_id = $2", identity.Serial, identity.AgentID).Scan(&notBefore)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusForbidden, "AGENT_CERTIFICATE_REJECTED")
		}
		return err
	})
	if failed(w, err) {
		return
	}
	lifetime := identity.NotAfter.Sub(notBefore)
	renewAfter := notBefore.Add(lifetime / 3 * 2)
	core.JSON(w, http.StatusOK, map[string]string{"certificate_not_after": stamp(identity.NotAfter), "renew_after": stamp(renewAfter)})
}
