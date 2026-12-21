package mail

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

var errStepUp = errors.New("re-authentication required")

var ports = map[int]bool{25: true, 465: true, 587: true, 2525: true}

type input struct {
	Host        *string `json:"host"`
	Port        *int    `json:"port"`
	Security    *string `json:"security"`
	Username    *string `json:"username"`
	Password    *string `json:"password"`
	FromAddress *string `json:"from_address"`
	FromName    *string `json:"from_name"`
	Revision    int64   `json:"revision"`
}

type change struct {
	host        string
	port        int
	security    string
	username    string
	fromAddress string
	fromName    string
}

func plainText(value string, limit int) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit && !strings.ContainsFunc(value, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
	})
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func validate(in input) (change, error) {
	out := change{host: strings.ToLower(strings.TrimSpace(text(in.Host))), username: text(in.Username), fromAddress: text(in.FromAddress), fromName: strings.TrimSpace(text(in.FromName))}
	switch {
	case in.Host == nil || !ValidHost(out.host):
		return out, reject(http.StatusBadRequest, "MAIL_HOST_INVALID")
	case in.Port == nil || !ports[*in.Port]:
		return out, reject(http.StatusBadRequest, "MAIL_PORT_INVALID")
	}
	out.port = *in.Port
	switch text(in.Security) {
	case SecuritySTARTTLS, SecurityTLS, SecurityNone:
		out.security = *in.Security
	default:
		return out, reject(http.StatusBadRequest, "MAIL_SECURITY_INVALID")
	}
	if !plainText(out.username, 254) {
		return out, reject(http.StatusBadRequest, "MAIL_USERNAME_INVALID")
	}
	if in.Password != nil && (len(*in.Password) > maxPassword || !plainText(*in.Password, maxPassword)) {
		return out, reject(http.StatusBadRequest, "MAIL_PASSWORD_INVALID")
	}
	if !ValidAddress(out.fromAddress) || !plainText(out.fromName, 100) {
		return out, reject(http.StatusBadRequest, "MAIL_FROM_INVALID")
	}
	return out, nil
}

func movesPassword(current record, next change) bool {
	return len(current.Sealed) > 0 && (current.Host != next.host || current.Port != next.port || current.Security != next.security || current.Username != next.username)
}

func changedFields(current record, found bool, next change, password string) []string {
	out := []string{}
	if !found || current.Host != next.host {
		out = append(out, "host")
	}
	if !found || current.Port != next.port {
		out = append(out, "port")
	}
	if !found || current.Security != next.security {
		out = append(out, "security")
	}
	if !found || current.Username != next.username {
		out = append(out, "username")
	}
	if password == "replaced" || password == "removed" {
		out = append(out, "password")
	}
	if !found || current.FromAddress != next.fromAddress {
		out = append(out, "from_address")
	}
	if !found || current.FromName != next.fromName {
		out = append(out, "from_name")
	}
	return out
}

func (s *Service) check(ctx context.Context, next change) error {
	limited, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	_, err := s.transport.Addresses(limited, next.host, next.security)
	switch Code(err) {
	case "":
		return nil
	case CodeAddressRefused:
		return reject(http.StatusBadRequest, "MAIL_ADDRESS_REFUSED")
	}
	return reject(http.StatusBadRequest, "MAIL_HOST_INVALID")
}

func (s *Service) put(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	var in input
	if !core.Decode(w, r, &in) {
		return
	}
	next, err := validate(in)
	if err != nil {
		fail(w, err)
		return
	}
	if err := s.check(r.Context(), next); err != nil {
		s.logger.Warn("mail server address was refused", "org", actor.OrgID, "host", next.host)
		fail(w, err)
		return
	}
	fresh := false
	if in.Password != nil && *in.Password != "" {
		if !s.app.Fresh(w, actor) {
			return
		}
		fresh = true
	}
	out, err := s.save(r.Context(), actor, in, next, fresh)
	if errors.Is(err, errStepUp) {
		if !s.app.Fresh(w, actor) {
			return
		}
		out, err = s.save(r.Context(), actor, in, next, true)
	}
	if err != nil {
		fail(w, err)
		return
	}
	s.logger.Info("mail server changed", "org", actor.OrgID, "revision", out.Revision, "password_set", out.PasswordSet)
	core.JSON(w, http.StatusOK, out)
}

func (s *Service) save(ctx context.Context, actor *core.Actor, in input, next change, fresh bool) (View, error) {
	var out View
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		current, found, err := load(ctx, tx, actor.OrgID, true)
		if err != nil {
			return err
		}
		if in.Revision != current.Revision {
			return reject(http.StatusConflict, "STALE_REVISION")
		}
		sealed, password := current.Sealed, "none"
		switch {
		case in.Password == nil:
			if len(sealed) > 0 {
				password = "kept"
			}
			if found && movesPassword(current, next) && !fresh {
				return errStepUp
			}
		case *in.Password == "":
			if len(sealed) > 0 {
				password = "removed"
			}
			sealed = nil
		default:
			if sealed, err = s.seal(actor.OrgID, *in.Password); err != nil {
				return err
			}
			password = "replaced"
		}
		now := s.app.Now()
		if found {
			_, err = tx.Exec(ctx, `UPDATE waf.mail_settings SET host = $2, port = $3, security = $4, username = $5, sealed_password = $6, from_address = $7, from_name = $8,
				revision = revision + 1, updated_by = $9, updated_at = $10 WHERE org_id = $1`,
				actor.OrgID, next.host, next.port, next.security, next.username, sealed, next.fromAddress, next.fromName, actor.UserID, now)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO waf.mail_settings (org_id, host, port, security, username, sealed_password, from_address, from_name, revision, updated_by, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10)`,
				actor.OrgID, next.host, next.port, next.security, next.username, sealed, next.fromAddress, next.fromName, actor.UserID, now)
		}
		if err != nil {
			return err
		}
		summary := map[string]any{
			"host": next.host, "port": next.port, "security": next.security, "username_set": next.username != "", "password": password,
			"from_address": next.fromAddress, "from_name": next.fromName, "changed": changedFields(current, found, next, password), "revision": current.Revision + 1,
		}
		if err := s.app.Audit(ctx, tx, actor, "mail.settings_update", "organization", actor.OrgID, summary, ""); err != nil {
			return err
		}
		out, err = view(ctx, tx, actor.OrgID)
		return err
	})
	return out, err
}
