package account

import (
	"encoding/base32"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
)

func (s *service) reauth(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in struct {
		Password *string `json:"password"`
		Code     *string `json:"code"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	password, code := text(in.Password), text(in.Code)
	if password == "" || len(password) > maxPassword || len(code) > maxCode {
		core.Fail(w, http.StatusBadRequest, "VALIDATION_FAILED")
		return
	}
	bucket := userBucket("reauth", actor.UserID)
	if !s.allow(w, r, bucket, shortWindow, 5) {
		return
	}
	ctx := r.Context()
	hash := ""
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT password_hash FROM waf.users WHERE id = $1", actor.UserID).Scan(&hash)
	})
	if err != nil {
		unavailable(w)
		return
	}
	if !authn.VerifyPassword(hash, password) {
		core.Fail(w, http.StatusUnauthorized, "CREDENTIALS_INVALID")
		return
	}
	now := s.app.Now()
	err = s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		enabled := false
		if err := tx.QueryRow(ctx, "SELECT mfa_enabled_at IS NOT NULL FROM waf.users WHERE id = $1 FOR UPDATE", actor.UserID).Scan(&enabled); err != nil {
			return err
		}
		if enabled {
			if err := s.secondFactor(ctx, tx, actor.UserID, code, false); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, "UPDATE waf.sessions SET reauth_at = $1::timestamptz, mfa_at = CASE WHEN $2::boolean THEN $1::timestamptz ELSE mfa_at END WHERE id = $3 AND revoked_at IS NULL", now, enabled, actor.SessionID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		return clearBucket(ctx, tx, bucket)
	})
	if errors.Is(err, errFactor) {
		core.Fail(w, http.StatusUnauthorized, "CREDENTIALS_INVALID")
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		s.app.ClearSession(w)
		core.Fail(w, http.StatusUnauthorized, "SESSION_REQUIRED")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	core.JSON(w, http.StatusOK, map[string]string{"reauth_at": stamp(now)})
}

func (s *service) passwordChange(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	var in struct {
		NewPassword *string `json:"new_password"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if authn.PasswordPolicy(text(in.NewPassword)) != nil {
		core.Fail(w, http.StatusBadRequest, "PASSWORD_WEAK")
		return
	}
	hash, err := authn.HashPassword(text(in.NewPassword))
	if err != nil {
		unavailable(w)
		return
	}
	ctx := r.Context()
	now := s.app.Now()
	err = s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.users SET password_hash = $1, password_changed_at = $2 WHERE id = $3", hash, now, actor.UserID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.sessions SET revoked_at = $1 WHERE user_id = $2 AND id <> $3 AND revoked_at IS NULL", now, actor.UserID, actor.SessionID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE waf.email_tokens SET used_at = $1 WHERE user_id = $2 AND kind = 'reset' AND used_at IS NULL", now, actor.UserID)
		return err
	})
	if err != nil {
		unavailable(w)
		return
	}
	noContent(w)
}

func (s *service) passwordForgot(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email *string `json:"email"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	ctx := r.Context()
	email := normalize(text(in.Email))
	allowed, err := s.app.Attempt(ctx, addressBucket("forgot", r), longWindow, 10)
	if err != nil {
		unavailable(w)
		return
	}
	if !allowed || !validEmail(email) {
		status(w, http.StatusAccepted, "reset_sent")
		return
	}
	if allowed, err = s.app.Attempt(ctx, emailBucket("forgot", email), longWindow, 3); err != nil {
		unavailable(w)
		return
	}
	if !allowed {
		status(w, http.StatusAccepted, "reset_sent")
		return
	}
	user, err := s.lookup(ctx, email)
	if err != nil {
		unavailable(w)
		return
	}
	if user.found && user.status == "active" {
		token, digest, err := authn.Token("rst_")
		if err != nil {
			unavailable(w)
			return
		}
		err = s.app.System(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT waf.email_token_create($1, $2, 'reset', $3, $4::interval)", s.app.Now(), user.id, digest, resetTTL.String()); err != nil {
				return err
			}
			return s.mailReset(ctx, tx, email, token)
		})
		if err != nil {
			unavailable(w)
			return
		}
	}
	status(w, http.StatusAccepted, "reset_sent")
}

func (s *service) passwordReset(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    *string `json:"token"`
		Password *string `json:"password"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if !s.allow(w, r, addressBucket("reset", r), shortWindow, 30) {
		return
	}
	token := text(in.Token)
	if token == "" || len(token) > maxToken {
		core.Fail(w, http.StatusBadRequest, "TOKEN_INVALID")
		return
	}
	if authn.PasswordPolicy(text(in.Password)) != nil {
		core.Fail(w, http.StatusBadRequest, "PASSWORD_WEAK")
		return
	}
	hash, err := authn.HashPassword(text(in.Password))
	if err != nil {
		unavailable(w)
		return
	}
	ctx := r.Context()
	var user *string
	err = s.app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.password_reset($1, $2, $3)::text", s.app.Now(), authn.HashToken(token), hash).Scan(&user)
	})
	if err != nil {
		unavailable(w)
		return
	}
	if user == nil {
		core.Fail(w, http.StatusBadRequest, "TOKEN_INVALID")
		return
	}
	s.app.AsUser(ctx, *user, func(tx pgx.Tx) error {
		email := ""
		if err := tx.QueryRow(ctx, "SELECT email FROM waf.users WHERE id = $1", *user).Scan(&email); err != nil {
			return err
		}
		return clearBucket(ctx, tx, emailBucket("login", email))
	})
	status(w, http.StatusOK, "password_reset")
}

func (s *service) mfaEnroll(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	if actor.MFAEnabled {
		core.Fail(w, http.StatusConflict, "MFA_ALREADY_ENABLED")
		return
	}
	secret, err := authn.TOTPSecret()
	if err != nil {
		unavailable(w)
		return
	}
	sealed, err := authn.Seal(s.app.Config.MFAKey, secret)
	if err != nil {
		unavailable(w)
		return
	}
	ctx := r.Context()
	stored := false
	err = s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE waf.users SET mfa_secret = $1 WHERE id = $2 AND mfa_enabled_at IS NULL", sealed, actor.UserID)
		stored = tag.RowsAffected() == 1
		return err
	})
	if err != nil {
		unavailable(w)
		return
	}
	if !stored {
		core.Fail(w, http.StatusConflict, "MFA_ALREADY_ENABLED")
		return
	}
	core.JSON(w, http.StatusOK, map[string]string{
		"secret":      base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret),
		"otpauth_uri": authn.TOTPURI(s.product(), actor.Email, secret),
	})
}

func (s *service) mfaActivate(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	code, ok := readCode(w, r)
	if !ok {
		return
	}
	bucket := userBucket("mfa", actor.UserID)
	if !s.allow(w, r, bucket, shortWindow, 5) {
		return
	}
	codes := make([]string, 0, recoveryCount)
	digests := make([][]byte, 0, recoveryCount)
	seen := map[string]bool{}
	for len(codes) < recoveryCount {
		fresh, err := authn.Code(3, 4)
		if err != nil {
			unavailable(w)
			return
		}
		if seen[fresh] {
			continue
		}
		seen[fresh] = true
		codes = append(codes, fresh)
		digests = append(digests, authn.HashToken(authn.NormalizeCode(fresh)))
	}
	ctx := r.Context()
	now := s.app.Now()
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		var sealed []byte
		enabled := false
		if err := tx.QueryRow(ctx, "SELECT mfa_secret, mfa_enabled_at IS NOT NULL FROM waf.users WHERE id = $1 FOR UPDATE", actor.UserID).Scan(&sealed, &enabled); err != nil {
			return err
		}
		if enabled {
			return errEnabled
		}
		if len(sealed) == 0 {
			return errNotEnrolled
		}
		secret, err := authn.Open(s.app.Config.MFAKey, sealed)
		if err != nil {
			return err
		}
		step, ok := authn.TOTPVerify(secret, compact(code), now, 0)
		if !ok {
			return errFactor
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.users SET mfa_enabled_at = $1, mfa_last_step = $2 WHERE id = $3", now, step, actor.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.sessions SET mfa_at = $1, reauth_at = $1 WHERE id = $2", now, actor.SessionID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM waf.recovery_codes WHERE user_id = $1", actor.UserID); err != nil {
			return err
		}
		for _, digest := range digests {
			if _, err := tx.Exec(ctx, "INSERT INTO waf.recovery_codes (user_id, code_hash, created_at) VALUES ($1, $2, $3)", actor.UserID, digest, now); err != nil {
				return err
			}
		}
		return clearBucket(ctx, tx, bucket)
	})
	switch {
	case errors.Is(err, errEnabled):
		core.Fail(w, http.StatusConflict, "MFA_ALREADY_ENABLED")
	case errors.Is(err, errNotEnrolled):
		core.Fail(w, http.StatusConflict, "MFA_NOT_ENROLLED")
	case errors.Is(err, errFactor):
		core.Fail(w, http.StatusUnauthorized, "MFA_INVALID")
	case err != nil:
		unavailable(w)
	default:
		core.JSON(w, http.StatusOK, map[string][]string{"recovery_codes": codes})
	}
}

func (s *service) mfaDisable(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	code, ok := readCode(w, r)
	if !ok {
		return
	}
	if !actor.MFAEnabled {
		core.Fail(w, http.StatusConflict, "MFA_NOT_ENABLED")
		return
	}
	bucket := userBucket("mfa", actor.UserID)
	if !s.allow(w, r, bucket, shortWindow, 5) {
		return
	}
	ctx := r.Context()
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		if err := s.secondFactor(ctx, tx, actor.UserID, code, true); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE waf.users SET mfa_secret = NULL, mfa_enabled_at = NULL, mfa_last_step = 0 WHERE id = $1", actor.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM waf.recovery_codes WHERE user_id = $1", actor.UserID); err != nil {
			return err
		}
		return clearBucket(ctx, tx, bucket)
	})
	if errors.Is(err, errFactor) {
		core.Fail(w, http.StatusUnauthorized, "MFA_INVALID")
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	noContent(w)
}

func (s *service) accountDelete(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	if !s.app.Fresh(w, actor) {
		return
	}
	var in struct {
		ConfirmEmail *string `json:"confirm_email"`
	}
	if !core.Decode(w, r, &in) {
		return
	}
	if in.ConfirmEmail == nil || normalize(*in.ConfirmEmail) != actor.Email {
		core.Fail(w, http.StatusBadRequest, "CONFIRMATION_MISMATCH")
		return
	}
	ctx := r.Context()
	deleted := false
	err := s.app.AsUser(ctx, actor.UserID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.account_delete($1)", s.app.Now()).Scan(&deleted)
	})
	if err != nil {
		unavailable(w)
		return
	}
	if !deleted {
		core.Fail(w, http.StatusConflict, "LAST_OWNER")
		return
	}
	s.app.ClearSession(w)
	noContent(w)
}
