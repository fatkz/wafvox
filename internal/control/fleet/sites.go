package fleet

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
)

type verification struct {
	Method   string `json:"method"`
	DNSName  string `json:"dns_name"`
	DNSValue string `json:"dns_value"`
	HTTPURL  string `json:"http_url"`
}

type site struct {
	ID               string       `json:"id"`
	EnvironmentID    string       `json:"environment_id"`
	Name             string       `json:"name"`
	Hostname         string       `json:"hostname"`
	Profile          string       `json:"profile"`
	OriginURL        string       `json:"origin_url"`
	OriginServerName string       `json:"origin_server_name"`
	Verified         bool         `json:"verified"`
	VerifiedAt       *string      `json:"verified_at"`
	EnforcementReady bool         `json:"enforcement_ready"`
	CreatedAt        string       `json:"created_at"`
	Verification     verification `json:"verification"`
}

const siteColumns = "s.id::text, s.environment_id::text, s.name, s.hostname, s.profile, s.origin_url, s.origin_server_name, s.ownership_token, s.verification_method, s.verified_at, waf.site_enforcement_ready(s.id, s.enforcement_ready), s.created_at"

var siteProfiles = map[string]bool{"inline": true, "nginx": true, "apache": true, "adapter": true}

var verifyMethods = map[string]bool{"dns_txt": true, "http_file": true, "local_demo": true}

func challengeURL(hostname string) string {
	return "https://" + hostname + challengePath
}

func scanSite(row pgx.Row, extra ...any) (site, error) {
	var out site
	var ownership string
	var verified *time.Time
	var created time.Time
	targets := append([]any{&out.ID, &out.EnvironmentID, &out.Name, &out.Hostname, &out.Profile, &out.OriginURL, &out.OriginServerName, &ownership, &out.Verification.Method, &verified, &out.EnforcementReady, &created}, extra...)
	if err := row.Scan(targets...); err != nil {
		return out, err
	}
	out.Verified = verified != nil
	out.VerifiedAt = stampOptional(verified)
	out.CreatedAt = stamp(created)
	out.Verification.DNSName = challengeLabel + out.Hostname
	out.Verification.DNSValue = ownership
	out.Verification.HTTPURL = challengeURL(out.Hostname)
	return out, nil
}

func (a *api) createSite(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "environment", "ENVIRONMENT_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Name             *string `json:"name"`
		Hostname         *string `json:"hostname"`
		Profile          *string `json:"profile"`
		OriginURL        *string `json:"origin_url"`
		OriginServerName *string `json:"origin_server_name"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	name, ok := slug(in.Name)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return
	}
	if in.Hostname == nil {
		core.Fail(w, http.StatusBadRequest, "HOSTNAME_INVALID")
		return
	}
	hostname, ok := dnsName(*in.Hostname)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "HOSTNAME_INVALID")
		return
	}
	if in.Profile == nil || !siteProfiles[*in.Profile] {
		core.Fail(w, http.StatusBadRequest, "PROFILE_INVALID")
		return
	}
	origin, ok := originURL(in.OriginURL)
	if !ok {
		core.Fail(w, http.StatusBadRequest, "ORIGIN_URL_INVALID")
		return
	}
	serverName := ""
	if in.OriginServerName != nil && *in.OriginServerName != "" {
		if serverName, ok = dnsName(*in.OriginServerName); !ok {
			core.Fail(w, http.StatusBadRequest, "ORIGIN_SERVER_NAME_INVALID")
			return
		}
	}
	ownership, _, err := authn.Token("own_")
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, "TOKEN_UNAVAILABLE")
		return
	}
	ctx := r.Context()
	var out site
	err = a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		known := false
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.environments e WHERE e.id = $1 AND ($2 = '' OR e.id = nullif($2, '')::uuid))", id, actor.Environment).Scan(&known); err != nil {
			return err
		}
		if !known {
			return reject(http.StatusNotFound, "ENVIRONMENT_UNKNOWN")
		}
		created, err := scanSite(tx.QueryRow(ctx, `INSERT INTO waf.sites AS s (org_id, environment_id, name, hostname, profile, origin_url, origin_server_name, ownership_token, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING `+siteColumns, actor.OrgID, id, name, hostname, *in.Profile, origin, serverName, ownership, a.app.Now()))
		if constraint, exists := duplicate(err); exists {
			if strings.Contains(constraint, "hostname") {
				return reject(http.StatusConflict, "SITE_EXISTS")
			}
			return reject(http.StatusConflict, "SITE_NAME_EXISTS")
		}
		if err != nil {
			return err
		}
		out = created
		return a.app.Audit(ctx, tx, actor, "site.create", "site", out.ID, map[string]any{"environment_id": id, "name": name, "hostname": hostname, "profile": out.Profile}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, out)
}

func (a *api) listSites(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "environment", "ENVIRONMENT_UNKNOWN")
	if !ok {
		return
	}
	limits, ok := paging(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	items := []site{}
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		known := false
		if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM waf.environments e WHERE e.id = $1 AND ($2 = '' OR e.id = nullif($2, '')::uuid))", id, actor.Environment).Scan(&known); err != nil {
			return err
		}
		if !known {
			return reject(http.StatusNotFound, "ENVIRONMENT_UNKNOWN")
		}
		rows, err := tx.Query(ctx, "SELECT "+siteColumns+` FROM waf.sites s WHERE s.environment_id = $1
			AND ($2 = '' OR (s.created_at, s.id) > (SELECT c.created_at, c.id FROM waf.sites c WHERE c.id = nullif($2, '')::uuid))
			ORDER BY s.created_at, s.id LIMIT $3`, id, limits.after, limits.limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanSite(rows)
			if err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, items)
}

func (a *api) loadSite(ctx context.Context, tx pgx.Tx, actor *core.Actor, id string) (site, string, error) {
	kind := ""
	out, err := scanSite(tx.QueryRow(ctx, "SELECT "+siteColumns+`, e.kind FROM waf.sites s JOIN waf.environments e ON e.id = s.environment_id AND e.org_id = s.org_id
		WHERE s.id = $1 AND ($2 = '' OR s.environment_id = nullif($2, '')::uuid)`, id, actor.Environment), &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, "", reject(http.StatusNotFound, "SITE_UNKNOWN")
	}
	return out, kind, err
}

func (a *api) getSite(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	ctx := r.Context()
	var out site
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		found, _, err := a.loadSite(ctx, tx, actor, id)
		out = found
		return err
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func equal(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (a *api) available(method string) bool {
	switch method {
	case "dns_txt":
		return a.deps.Resolver != nil
	case "http_file":
		return a.deps.Fetch != nil
	}
	return true
}

func (a *api) proven(ctx context.Context, method string, target site) bool {
	ctx, cancel := context.WithTimeout(ctx, proofTimeout)
	defer cancel()
	want := target.Verification.DNSValue
	switch method {
	case "dns_txt":
		records, err := a.deps.Resolver(ctx, target.Verification.DNSName)
		if err != nil {
			return false
		}
		found := false
		for _, record := range records {
			if equal(strings.TrimSpace(record), want) {
				found = true
			}
		}
		return found
	case "http_file":
		status, body, err := a.deps.Fetch(ctx, target.Verification.HTTPURL)
		if err != nil || status != http.StatusOK || len(body) > maxProofBody {
			return false
		}
		return equal(strings.TrimSpace(string(body)), want)
	}
	return false
}

func (a *api) verifySite(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	var in struct {
		Method *string `json:"method"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.Method == nil || !verifyMethods[*in.Method] {
		core.Fail(w, http.StatusBadRequest, "METHOD_INVALID")
		return
	}
	method := *in.Method
	ctx := r.Context()
	var target site
	kind := ""
	err := a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		found, environmentKind, err := a.loadSite(ctx, tx, actor, id)
		target, kind = found, environmentKind
		return err
	})
	if failed(w, err) {
		return
	}
	if method == "local_demo" {
		if !a.app.Config.Demo || kind == "production" || !a.demo[target.Hostname] {
			core.Fail(w, http.StatusForbidden, "DEMO_VERIFICATION_DISABLED")
			return
		}
	} else {
		if !a.available(method) {
			core.Fail(w, http.StatusServiceUnavailable, "VERIFICATION_UNAVAILABLE")
			return
		}
		allowed, err := a.app.Attempt(ctx, "site-verify:"+id, verifyWindow, verifyLimit)
		if err != nil {
			core.Fail(w, http.StatusServiceUnavailable, storeUnavailable)
			return
		}
		if !allowed {
			core.Fail(w, http.StatusTooManyRequests, "VERIFY_RATE_LIMITED")
			return
		}
		if !a.proven(ctx, method, target) {
			core.Fail(w, http.StatusConflict, "OWNERSHIP_NOT_PROVEN")
			return
		}
	}
	var out site
	err = a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		updated, err := scanSite(tx.QueryRow(ctx, "UPDATE waf.sites AS s SET verified_at = $1, verification_method = $2 WHERE s.id = $3 AND s.ownership_token = $4 AND s.hostname = $5 RETURNING "+siteColumns,
			a.app.Now(), method, id, target.Verification.DNSValue, target.Hostname))
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusConflict, "OWNERSHIP_NOT_PROVEN")
		}
		if err != nil {
			return err
		}
		out = updated
		return a.app.Audit(ctx, tx, actor, "site.verify", "site", id, map[string]any{"method": method, "hostname": out.Hostname}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (a *api) createCode(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	id, ok := pathID(w, r, "site", "SITE_UNKNOWN")
	if !ok {
		return
	}
	if actor.Kind != "user" {
		core.Fail(w, http.StatusForbidden, "SESSION_REQUIRED")
		return
	}
	if r.ContentLength != 0 {
		var in struct{}
		if !core.Decode(w, r, &in) {
			return
		}
	}
	code, err := authn.Code(4, 5)
	if err != nil {
		core.Fail(w, http.StatusServiceUnavailable, "TOKEN_UNAVAILABLE")
		return
	}
	ctx := r.Context()
	now := a.app.Now()
	expires := now.Add(codeLifetime)
	err = a.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var verified *time.Time
		err := tx.QueryRow(ctx, "SELECT s.verified_at FROM waf.sites s WHERE s.id = $1 FOR UPDATE", id).Scan(&verified)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject(http.StatusNotFound, "SITE_UNKNOWN")
		}
		if err != nil {
			return err
		}
		if verified == nil {
			return reject(http.StatusConflict, "SITE_NOT_VERIFIED")
		}
		open := 0
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM waf.enrollment_codes c WHERE c.site_id = $1 AND c.used_at IS NULL AND c.expires_at > $2", id, now).Scan(&open); err != nil {
			return err
		}
		if open >= maxOpenCodes {
			return reject(http.StatusConflict, "TOO_MANY_CODES")
		}
		record := ""
		if err := tx.QueryRow(ctx, "INSERT INTO waf.enrollment_codes (org_id, site_id, code_hash, created_by, expires_at, created_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text",
			actor.OrgID, id, authn.HashToken(authn.NormalizeCode(code)), actor.UserID, expires, now).Scan(&record); err != nil {
			return err
		}
		return a.app.Audit(ctx, tx, actor, "enrollment_code.create", "enrollment_code", record, map[string]any{"site_id": id, "expires_at": stamp(expires)}, "")
	})
	if failed(w, err) {
		return
	}
	core.JSON(w, http.StatusCreated, map[string]string{"code": code, "expires_at": stamp(expires)})
}
