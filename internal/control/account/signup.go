package account

import (
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
)

type registration struct {
	email        string
	name         string
	organization string
	password     string
	hash         string
}

func validate(w http.ResponseWriter, email, name, password, organization *string) (*registration, bool) {
	form := &registration{email: normalize(text(email)), password: text(password)}
	if !validEmail(form.email) {
		core.Fail(w, http.StatusBadRequest, "EMAIL_INVALID")
		return nil, false
	}
	var ok bool
	if form.name, ok = clean(text(name)); !ok {
		core.Fail(w, http.StatusBadRequest, "NAME_INVALID")
		return nil, false
	}
	if form.organization, ok = clean(text(organization)); !ok {
		core.Fail(w, http.StatusBadRequest, "ORGANIZATION_NAME_INVALID")
		return nil, false
	}
	if authn.PasswordPolicy(form.password) != nil {
		core.Fail(w, http.StatusBadRequest, "PASSWORD_WEAK")
		return nil, false
	}
	return form, true
}

func (form *registration) seal(w http.ResponseWriter) bool {
	hash, err := authn.HashPassword(form.password)
	if err != nil {
		unavailable(w)
		return false
	}
	form.hash, form.password = hash, ""
	return true
}

func (s *service) setup(w http.ResponseWriter, r *http.Request) {
	if s.verifySetup == nil {
		core.Fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	ctx := r.Context()
	needed := false
	err := s.app.System(ctx, func(tx pgx.Tx) error {
		var err error
		needed, err = s.bootstrap(ctx, tx)
		return err
	})
	if err != nil {
		unavailable(w)
		return
	}
	if !needed {
		core.Fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	var in struct {
		SetupToken       *string `json:"setup_token"`
		Email            *string `json:"email"`
		Name             *string `json:"name"`
		Password         *string `json:"password"`
		OrganizationName *string `json:"organization_name"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	form, ok := validate(w, in.Email, in.Name, in.Password, in.OrganizationName)
	if !ok {
		return
	}
	if !s.allow(w, r, addressBucket("setup", r), longWindow, 10) {
		return
	}
	token := text(in.SetupToken)
	if token == "" || len(token) > maxSetupToken {
		core.Fail(w, http.StatusForbidden, "SETUP_TOKEN_INVALID")
		return
	}
	if !form.seal(w) {
		return
	}
	grant, err := s.startSession(r, false)
	if err != nil {
		unavailable(w)
		return
	}
	valid, err := s.verifySetup(ctx, token)
	if err != nil {
		unavailable(w)
		return
	}
	if !valid {
		core.Fail(w, http.StatusForbidden, "SETUP_TOKEN_INVALID")
		return
	}
	err = s.provision(ctx, form.organization, func(tx pgx.Tx, slug string) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", setupLock); err != nil {
			return err
		}
		open, err := s.bootstrap(ctx, tx)
		if err != nil {
			return err
		}
		if !open {
			return errClosed
		}
		var user, org string
		if err := tx.QueryRow(ctx, "SELECT user_id::text, org_id::text FROM waf.signup($1, $2, $3, $4, $5, true)", form.email, form.name, form.hash, form.organization, slug).Scan(&user, &org); err != nil {
			return err
		}
		return grant.store(tx, user)
	})
	if errors.Is(err, errClosed) || constraint(err) == emailUnique {
		core.Fail(w, http.StatusNotFound, "NOT_FOUND")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	grant.issue(w, http.StatusCreated, map[string]any{"status": "created"})
}

func (s *service) setupStatus(w http.ResponseWriter, r *http.Request) {
	needed := false
	if s.verifySetup != nil {
		ctx := r.Context()
		err := s.app.System(ctx, func(tx pgx.Tx) error {
			var err error
			needed, err = s.bootstrap(ctx, tx)
			return err
		})
		if err != nil {
			unavailable(w)
			return
		}
	}
	core.JSON(w, http.StatusOK, map[string]bool{"needed": needed, "demo": s.app.Config.Demo, "signup": s.app.Config.Signup})
}

func (s *service) signup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email            *string `json:"email"`
		Name             *string `json:"name"`
		Password         *string `json:"password"`
		OrganizationName *string `json:"organization_name"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if !s.allow(w, r, addressBucket("signup", r), longWindow, 10) {
		return
	}
	form, ok := validate(w, in.Email, in.Name, in.Password, in.OrganizationName)
	if !ok || !form.seal(w) {
		return
	}
	ctx := r.Context()
	existing, err := s.lookup(ctx, form.email)
	if err != nil {
		unavailable(w)
		return
	}
	if !existing.found {
		err = s.provision(ctx, form.organization, func(tx pgx.Tx, slug string) error {
			var user, org string
			if err := tx.QueryRow(ctx, "SELECT user_id::text, org_id::text FROM waf.signup($1, $2, $3, $4, $5, false)", form.email, form.name, form.hash, form.organization, slug).Scan(&user, &org); err != nil {
				return err
			}
			return s.sendVerification(ctx, tx, user, form.email)
		})
		if err == nil {
			status(w, http.StatusAccepted, "verification_sent")
			return
		}
		if constraint(err) != emailUnique {
			unavailable(w)
			return
		}
		if existing, err = s.lookup(ctx, form.email); err != nil {
			unavailable(w)
			return
		}
	}
	switch {
	case existing.found && existing.status == "pending":
		err = s.resendPending(ctx, form.email)
	case existing.found:
		err = s.app.System(ctx, func(tx pgx.Tx) error { return s.mailExists(ctx, tx, form.email) })
	}
	if err != nil {
		unavailable(w)
		return
	}
	status(w, http.StatusAccepted, "verification_sent")
}

func (s *service) verifyEmail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    *string `json:"token"`
		Password *string `json:"password"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if !s.allow(w, r, addressBucket("verify", r), shortWindow, 30) {
		return
	}
	token, password := text(in.Token), text(in.Password)
	if token == "" || len(token) > maxToken || password == "" || len(password) > maxPassword {
		core.Fail(w, http.StatusBadRequest, "VALIDATION_FAILED")
		return
	}
	ctx := r.Context()
	digest := authn.HashToken(token)
	var owner, hash string
	err := s.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT user_id::text, password_hash FROM waf.email_token_owner($1, 'verify', $2)", s.app.Now(), digest).Scan(&owner, &hash)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		authn.VerifyAbsent(password)
		core.Fail(w, http.StatusBadRequest, "TOKEN_INVALID")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	if !authn.VerifyPassword(hash, password) {
		core.Fail(w, http.StatusBadRequest, "TOKEN_INVALID")
		return
	}
	var user *string
	err = s.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.email_verify($1, $2)::text", s.app.Now(), digest).Scan(&user)
	})
	if err != nil {
		unavailable(w)
		return
	}
	if user == nil {
		core.Fail(w, http.StatusBadRequest, "TOKEN_INVALID")
		return
	}
	status(w, http.StatusOK, "verified")
}

func (s *service) verifyResend(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email *string `json:"email"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	email := normalize(text(in.Email))
	allowed, err := s.app.Attempt(ctx, addressBucket("resend", r), longWindow, 10)
	if err != nil {
		unavailable(w)
		return
	}
	if allowed && validEmail(email) {
		if err := s.resendPending(ctx, email); err != nil {
			unavailable(w)
			return
		}
	}
	status(w, http.StatusAccepted, "verification_sent")
}
