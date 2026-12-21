package demo

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
	"wafcore/internal/enroll"
)

type Config struct {
	Hostname         string
	OriginURL        string
	OriginServerName string
	Agents           []string
	LocalRoot        *x509.Certificate
	Issuer           *enroll.Issuer
}

func (c Config) valid() bool {
	return c.Hostname != "" && c.OriginURL != "" && c.LocalRoot != nil && c.Issuer != nil
}

func Seed(ctx context.Context, app *core.App, cfg Config) (string, error) {
	if !app.Config.Demo || !cfg.valid() {
		return "", errors.New("demo setup is closed")
	}
	token, _, err := authn.Token("own_")
	if err != nil {
		return "", err
	}
	var site *string
	err = app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.demo_site($1, $2, $3, $4, $5)::text", app.Now(), cfg.Hostname, cfg.OriginURL, cfg.OriginServerName, token).Scan(&site)
	})
	if err != nil || site == nil {
		return "", err
	}
	return *site, nil
}

func Run(ctx context.Context, app *core.App, cfg Config, every time.Duration) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		limited, cancel := context.WithTimeout(ctx, 5*time.Second)
		site, _ := Seed(limited, app, cfg)
		cancel()
		if site != "" {
			return
		}
		timer.Reset(every)
	}
}

type request struct {
	CSR     *string `json:"csr"`
	Name    *string `json:"name"`
	Version *string `json:"version"`
}

func bootstrap(r *http.Request, cfg Config) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	chain := r.TLS.VerifiedChains[0]
	if len(chain) < 2 || !bytes.Equal(chain[len(chain)-1].Raw, cfg.LocalRoot.Raw) {
		return false
	}
	return slices.Contains(cfg.Agents, chain[0].Subject.CommonName)
}

func Register(agentMux *http.ServeMux, app *core.App, cfg Config) {
	agentMux.HandleFunc("POST /agent/v1/enroll-demo", func(w http.ResponseWriter, r *http.Request) {
		core.RequestID(w)
		if !app.Config.Demo || !cfg.valid() {
			core.Fail(w, http.StatusNotFound, "NOT_FOUND")
			return
		}
		if !bootstrap(r, cfg) {
			core.Fail(w, http.StatusForbidden, "ENROLLMENT_REJECTED")
			return
		}
		if allowed, err := app.Attempt(r.Context(), "demo-enroll:"+core.ClientIP(r).String(), 15*time.Minute, 60); err != nil || !allowed {
			core.Fail(w, http.StatusTooManyRequests, "TOO_MANY_ATTEMPTS")
			return
		}
		var in request
		if !core.Decode(w, r, &in) {
			return
		}
		if in.CSR == nil || in.Name == nil || in.Version == nil || len(*in.Name) == 0 || len(*in.Name) > 80 || len(*in.Version) > 60 {
			core.Fail(w, http.StatusBadRequest, "VALIDATION_FAILED")
			return
		}
		var agent, org, site, environment string
		var issued *enroll.Issued
		err := app.System(r.Context(), func(tx pgx.Tx) error {
			if err := tx.QueryRow(r.Context(), "SELECT agent_id::text, org_id::text, site_id::text, environment_id::text FROM waf.demo_agent($1, $2, $3, $4)", app.Now(), cfg.Hostname, *in.Name, *in.Version).Scan(&agent, &org, &site, &environment); err != nil {
				return err
			}
			var err error
			if issued, err = cfg.Issuer.Issue([]byte(*in.CSR), agent, app.Now()); err != nil {
				return errInvalid
			}
			if _, err := tx.Exec(r.Context(), "SELECT set_config('waf.org_id', $1, true)", org); err != nil {
				return err
			}
			_, err = tx.Exec(r.Context(), "INSERT INTO waf.agent_certificates (serial, org_id, agent_id, fingerprint, not_before, not_after) VALUES ($1, $2, $3, $4, $5, $6)",
				issued.Serial, org, agent, issued.Fingerprint, issued.NotBefore, issued.NotAfter)
			return err
		})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			core.Fail(w, http.StatusConflict, "DEMO_SITE_MISSING")
		case errors.Is(err, errInvalid):
			core.Fail(w, http.StatusBadRequest, "CSR_INVALID")
		case err != nil:
			core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		default:
			core.JSON(w, http.StatusCreated, map[string]any{
				"agent_id": agent, "organization_id": org, "site_id": site, "environment_id": environment, "hostname": cfg.Hostname,
				"certificate": string(issued.CertPEM), "chain": string(issued.ChainPEM), "not_after": issued.NotAfter.UTC(),
			})
		}
	})
}

var errInvalid = errors.New("invalid certificate request")

type mail struct {
	ID        int64     `json:"id"`
	Recipient string    `json:"recipient"`
	Kind      string    `json:"kind"`
	Subject   string    `json:"subject"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

type agentState struct {
	Name          string     `json:"name"`
	Status        string     `json:"status"`
	Version       string     `json:"version"`
	PolicyVersion string     `json:"policy_version"`
	Health        string     `json:"health"`
	LastSeenAt    *time.Time `json:"last_seen_at"`
	Connected     bool       `json:"connected"`
}

func Hooks(mux *http.ServeMux, app *core.App, cfg Config) {
	mux.HandleFunc("GET /__test/mailbox", func(w http.ResponseWriter, r *http.Request) {
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil {
			limit = 20
		}
		items := []mail{}
		err = app.System(r.Context(), func(tx pgx.Tx) error {
			rows, err := tx.Query(r.Context(), "SELECT id, recipient, kind, subject, body, created_at FROM waf.mail_list($1, $2)", r.URL.Query().Get("to"), limit)
			if err != nil {
				return err
			}
			items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (mail, error) {
				var m mail
				err := row.Scan(&m.ID, &m.Recipient, &m.Kind, &m.Subject, &m.Body, &m.CreatedAt)
				return m, err
			})
			return err
		})
		if err != nil {
			core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
			return
		}
		core.JSON(w, http.StatusOK, map[string]any{"items": items})
	})
	mux.HandleFunc("POST /__test/staff", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Email string `json:"email"`
			Role  string `json:"role"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil || in.Email == "" || (in.Role != "operator" && in.Role != "support") {
			core.Fail(w, http.StatusBadRequest, "REQUEST_INVALID")
			return
		}
		var user *string
		err := app.System(r.Context(), func(tx pgx.Tx) error {
			return tx.QueryRow(r.Context(), "SELECT waf.staff_assign($1, $2)::text", in.Email, in.Role).Scan(&user)
		})
		if err != nil {
			core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
			return
		}
		if user == nil {
			core.Fail(w, http.StatusNotFound, "ACCOUNT_UNKNOWN")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /__test/policy-tamper", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Org     string `json:"org"`
			Version string `json:"version"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil || in.Org == "" || in.Version == "" {
			core.Fail(w, http.StatusBadRequest, "REQUEST_INVALID")
			return
		}
		changed := int64(0)
		err := app.Tx(r.Context(), in.Org, "", func(tx pgx.Tx) error {
			var raw []byte
			if err := tx.QueryRow(r.Context(), "SELECT envelope FROM waf.policy_versions WHERE id = $1 FOR UPDATE", in.Version).Scan(&raw); err != nil {
				return err
			}
			var envelope map[string]any
			if err := json.Unmarshal(raw, &envelope); err != nil {
				return err
			}
			envelope["signature"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
			broken, err := json.Marshal(envelope)
			if err != nil {
				return err
			}
			tag, err := tx.Exec(r.Context(), "UPDATE waf.policy_versions SET envelope = $2 WHERE id = $1", in.Version, broken)
			changed = tag.RowsAffected()
			return err
		})
		if err != nil || changed != 1 {
			core.Fail(w, http.StatusNotFound, "VERSION_UNKNOWN")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /__test/demo", func(w http.ResponseWriter, r *http.Request) {
		agents := []agentState{}
		err := app.System(r.Context(), func(tx pgx.Tx) error {
			rows, err := tx.Query(r.Context(), "SELECT name, status, version, policy_version, health, last_seen_at FROM waf.demo_state($1)", cfg.Hostname)
			if err != nil {
				return err
			}
			agents, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (agentState, error) {
				var a agentState
				err := row.Scan(&a.Name, &a.Status, &a.Version, &a.PolicyVersion, &a.Health, &a.LastSeenAt)
				a.Connected = a.Status == "active" && a.LastSeenAt != nil && app.Now().Sub(*a.LastSeenAt) <= 90*time.Second
				return a, err
			})
			return err
		})
		if err != nil {
			core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
			return
		}
		core.JSON(w, http.StatusOK, map[string]any{"hostname": cfg.Hostname, "agents": agents})
	})
}
