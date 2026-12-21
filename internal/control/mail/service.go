package mail

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/authn"
	"wafcore/internal/control/core"
)

const (
	maxAttempts  = 5
	claimLease   = 5 * time.Minute
	testsPerMin  = 6
	defaultPoll  = 5 * time.Second
	checkTimeout = 10 * time.Second
	maxPassword  = 512
	base         = "/api/v1/orgs/{org}/mail"
)

var defaultBackoff = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

type Deps struct {
	Resolver Resolver
	Dial     func(ctx context.Context, network, address string) (net.Conn, error)
	Roots    *x509.CertPool
	Logger   *slog.Logger
	Poll     time.Duration
	Backoff  []time.Duration
	Timeout  time.Duration
}

type Service struct {
	app       *core.App
	transport *Transport
	key       []byte
	logger    *slog.Logger
	poll      time.Duration
	backoff   []time.Duration
}

func New(app *core.App, deps Deps) (*Service, error) {
	if app == nil {
		return nil, errors.New("mail service needs the application")
	}
	if len(app.Config.MFAKey) != 32 {
		return nil, errors.New("key for sealing mail passwords must be 32 bytes")
	}
	key := sha256.Sum256(append([]byte("wafcore-mail-settings\x00"), app.Config.MFAKey...))
	s := &Service{app: app, key: key[:], logger: deps.Logger, poll: deps.Poll, backoff: deps.Backoff}
	if s.logger == nil {
		s.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if s.poll <= 0 {
		s.poll = defaultPoll
	}
	if len(s.backoff) == 0 {
		s.backoff = defaultBackoff
	}
	hello := ""
	if public, err := url.Parse(app.Config.PublicURL); err == nil {
		hello = public.Hostname()
	}
	s.transport = &Transport{Resolver: deps.Resolver, Dial: deps.Dial, Roots: deps.Roots, Hello: hello, Timeout: deps.Timeout, Now: app.Now}
	return s, nil
}

func (s *Service) bound(org string) []byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("wafcore-mail-settings\x00password\x00" + org))
	return mac.Sum(nil)
}

func (s *Service) seal(org, password string) ([]byte, error) {
	return authn.Seal(s.bound(org), []byte(password))
}

func (s *Service) open(org string, sealed []byte) (string, error) {
	if len(sealed) == 0 {
		return "", nil
	}
	plain, err := authn.Open(s.bound(org), sealed)
	if err != nil {
		return "", errors.New("sealed mail password could not be opened")
	}
	return string(plain), nil
}

type record struct {
	Host        string
	Port        int
	Security    string
	Username    string
	Sealed      []byte
	FromAddress string
	FromName    string
	Revision    int64
	UpdatedBy   *string
	UpdatedAt   time.Time
}

func load(ctx context.Context, tx pgx.Tx, org string, lock bool) (record, bool, error) {
	query := `SELECT host, port, security, username, sealed_password, from_address, from_name, revision, updated_by::text, updated_at FROM waf.mail_settings WHERE org_id = $1`
	if lock {
		query += " FOR UPDATE"
	}
	var r record
	err := tx.QueryRow(ctx, query, org).Scan(&r.Host, &r.Port, &r.Security, &r.Username, &r.Sealed, &r.FromAddress, &r.FromName, &r.Revision, &r.UpdatedBy, &r.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return record{}, false, nil
	}
	return r, err == nil, err
}

func (s *Service) server(org string, r record) (Server, error) {
	password, err := s.open(org, r.Sealed)
	if err != nil {
		return Server{}, err
	}
	return Server{Host: r.Host, Port: r.Port, Security: r.Security, Username: r.Username, Password: password, FromAddress: r.FromAddress, FromName: r.FromName}, nil
}

type Last struct {
	State string `json:"state"`
	At    string `json:"at"`
	Code  string `json:"code"`
}

type View struct {
	Configured  bool    `json:"configured"`
	Host        string  `json:"host"`
	Port        int     `json:"port"`
	Security    string  `json:"security"`
	Username    string  `json:"username"`
	PasswordSet bool    `json:"password_set"`
	FromAddress string  `json:"from_address"`
	FromName    string  `json:"from_name"`
	Revision    int64   `json:"revision"`
	UpdatedAt   *string `json:"updated_at"`
	UpdatedBy   *string `json:"updated_by"`
	Last        *Last   `json:"last"`
	Queued      int64   `json:"queued"`
}

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func view(ctx context.Context, tx pgx.Tx, org string) (View, error) {
	r, found, err := load(ctx, tx, org, false)
	if err != nil || !found {
		return View{}, err
	}
	out := View{Configured: true, Host: r.Host, Port: r.Port, Security: r.Security, Username: r.Username, PasswordSet: len(r.Sealed) > 0,
		FromAddress: r.FromAddress, FromName: r.FromName, Revision: r.Revision, UpdatedBy: r.UpdatedBy}
	updated := stamp(r.UpdatedAt)
	out.UpdatedAt = &updated
	var state, code *string
	var at *time.Time
	if err := tx.QueryRow(ctx, "SELECT last_state, last_at, last_code, queued FROM waf.mail_status($1)", org).Scan(&state, &at, &code, &out.Queued); err != nil {
		return View{}, err
	}
	if state != nil && at != nil {
		out.Last = &Last{State: *state, At: stamp(*at)}
		if code != nil {
			out.Last.Code = *code
		}
	}
	return out, nil
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+base, s.app.OrgWide(core.OrgUpdate, s.get))
	mux.HandleFunc("PUT "+base, s.app.OrgWide(core.OrgUpdate, interactive(s.put)))
	mux.HandleFunc("DELETE "+base, s.app.OrgWide(core.OrgUpdate, interactive(s.remove)))
	mux.HandleFunc("POST "+base+"/test", s.app.OrgWide(core.OrgUpdate, interactive(s.test)))
}

func interactive(next core.Handler) core.Handler {
	return func(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
		w.Header().Set("Cache-Control", "no-store")
		if actor.Kind != "user" {
			core.Fail(w, http.StatusForbidden, "SESSION_REQUIRED")
			return
		}
		next(w, r, actor)
	}
}

type problem struct {
	status int
	code   string
}

func (p *problem) Error() string {
	return "request rejected: " + p.code
}

func reject(status int, code string) error {
	return &problem{status: status, code: code}
}

func fail(w http.ResponseWriter, err error) {
	var known *problem
	if errors.As(err, &known) {
		core.Fail(w, known.status, known.code)
		return
	}
	core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
}

func (s *Service) get(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	w.Header().Set("Cache-Control", "no-store")
	var out View
	err := s.app.AsOrg(r.Context(), actor, func(tx pgx.Tx) error {
		var err error
		out, err = view(r.Context(), tx, actor.OrgID)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	core.JSON(w, http.StatusOK, out)
}

func (s *Service) remove(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	ctx := r.Context()
	var out View
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM waf.mail_settings WHERE org_id = $1", actor.OrgID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return reject(http.StatusNotFound, "MAIL_NOT_CONFIGURED")
		}
		var unqueued int64
		if err := tx.QueryRow(ctx, "SELECT waf.mail_unqueue($1)", actor.OrgID).Scan(&unqueued); err != nil {
			return err
		}
		if err := s.app.Audit(ctx, tx, actor, "mail.settings_delete", "organization", actor.OrgID, map[string]any{"unqueued": unqueued}, ""); err != nil {
			return err
		}
		out, err = view(ctx, tx, actor.OrgID)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.logger.Info("mail server removed", "org", actor.OrgID)
	core.JSON(w, http.StatusOK, out)
}

func (s *Service) test(w http.ResponseWriter, r *http.Request, actor *core.Actor) {
	ctx := r.Context()
	var current record
	found := false
	err := s.app.AsOrg(ctx, actor, func(tx pgx.Tx) error {
		var err error
		current, found, err = load(ctx, tx, actor.OrgID, false)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	if !found {
		core.Fail(w, http.StatusConflict, "MAIL_NOT_CONFIGURED")
		return
	}
	server, err := s.server(actor.OrgID, current)
	if err != nil {
		s.logger.Warn("mail password could not be opened", "org", actor.OrgID)
		core.Fail(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE")
		return
	}
	allowed, err := s.app.Attempt(ctx, "mail_test:"+actor.OrgID, time.Minute, testsPerMin)
	if err != nil {
		fail(w, err)
		return
	}
	if !allowed {
		core.Fail(w, http.StatusTooManyRequests, "TEST_RATE_LIMITED")
		return
	}
	product := s.app.Config.Product
	subject := product + ": test message"
	body := "Hello,\n\nThis is a test message from " + product + ". The mail server of your organization delivers mail.\n"
	sent := s.transport.Send(ctx, server, Message{To: actor.Email, Subject: subject, Body: body})
	state, code := "sent", ""
	if sent != nil {
		state, code = "failed", Code(sent)
		if code == "" {
			code = CodeConnectFailed
		}
	}
	keep := context.WithoutCancel(ctx)
	err = s.app.AsOrg(keep, actor, func(tx pgx.Tx) error {
		if _, err := tx.Exec(keep, "SELECT waf.mail_record($1, $2, $3, $4, $5, $6, $7)", s.app.Now(), actor.OrgID, actor.Email, subject, body, state, code); err != nil {
			return err
		}
		return s.app.Audit(keep, tx, actor, "mail.test", "organization", actor.OrgID, map[string]any{"state": state, "code": code}, "")
	})
	if err != nil {
		fail(w, err)
		return
	}
	s.logger.Info("mail test", "org", actor.OrgID, "state", state, "code", code)
	if sent != nil {
		problemWithDetail(w, http.StatusBadGateway, "MAIL_SEND_FAILED", code)
		return
	}
	core.JSON(w, http.StatusOK, map[string]string{"state": "sent"})
}

func problemWithDetail(w http.ResponseWriter, status int, code, detail string) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	core.JSON(w, status, map[string]string{"error": "unavailable", "code": code, "detail": detail, "request_id": core.RequestID(w)})
}
