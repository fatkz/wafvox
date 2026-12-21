package kit

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/authn"
	"wafcore/internal/tlsx"
)

type Summary struct {
	Deleted  int
	Gone     int
	Refused  int
	TimedOut int
	Deferred int
}

type account struct {
	Base     string   `json:"base"`
	Origin   string   `json:"origin"`
	Hooks    string   `json:"hooks"`
	Email    string   `json:"email"`
	Password string   `json:"password"`
	Orgs     []string `json:"organization_ids"`
	Secret   string   `json:"second_step_secret,omitempty"`
	Codes    []string `json:"recovery_codes,omitempty"`
	Tries    int      `json:"tries,omitempty"`
}

type runner interface {
	Run() int
}

const (
	sweepWorkers = 6
	sweepTries   = 3
	sweepReason  = "test kit removes the organisations of a finished test run"
)

var (
	sweepLimit = 120 * time.Second
	deferAge   = time.Hour
	journal    = fmt.Sprintf("%d-%s", time.Now().UnixNano(), Token(4))
	registry   = struct {
		sync.Mutex
		accounts []*account
		err      error
	}{}
)

func (p *Panel) observe(method, path string, body any, reply Reply) {
	if method != http.MethodPost || reply.Status < 200 || reply.Status > 299 {
		return
	}
	switch path {
	case "/api/v1/auth/signup":
		if fields, ok := body.(map[string]string); ok && fields["email"] != "" && reply.Status == http.StatusAccepted {
			remember(p.base, p.origin, fields["email"], fields["password"])
		}
	case "/api/v1/auth/mfa/enroll":
		var enrolled struct {
			Secret string `json:"secret"`
		}
		if p.Email != "" && json.Unmarshal(reply.Body, &enrolled) == nil && enrolled.Secret != "" {
			amend(p.Email, func(known *account) {
				known.Secret, known.Codes = enrolled.Secret, nil
			})
		}
	case "/api/v1/auth/mfa/activate":
		var activated struct {
			Codes []string `json:"recovery_codes"`
		}
		if p.Email != "" && json.Unmarshal(reply.Body, &activated) == nil && len(activated.Codes) > 0 {
			amend(p.Email, func(known *account) {
				known.Codes = activated.Codes
			})
		}
	}
}

func remember(base, origin, email, password string) {
	registry.Lock()
	defer registry.Unlock()
	registry.accounts = append(registry.accounts, &account{Base: base, Origin: origin, Hooks: os.Getenv("CONTROL_HOOKS_URL"), Email: email, Password: password})
	persist()
}

func amend(email string, change func(*account)) {
	registry.Lock()
	defer registry.Unlock()
	for _, known := range registry.accounts {
		if known.Email == email {
			change(known)
		}
	}
	persist()
}

func persist() {
	directory := pendingDir()
	if directory == "" {
		return
	}
	name := filepath.Join(directory, journal+".json")
	if len(registry.accounts) == 0 {
		if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
			registry.err = err
		}
		return
	}
	data, err := json.Marshal(registry.accounts)
	if err == nil {
		err = os.MkdirAll(directory, 0o700)
	}
	if err == nil {
		err = os.WriteFile(name+".part", data, 0o600)
	}
	if err == nil {
		err = os.Rename(name+".part", name)
	}
	if err != nil {
		registry.err = err
	}
}

func drain() []*account {
	registry.Lock()
	defer registry.Unlock()
	taken := registry.accounts
	registry.accounts = nil
	return taken
}

func pendingDir() string {
	if directory := os.Getenv("KIT_PENDING_DIR"); directory != "" {
		return directory
	}
	if cache := os.Getenv("GOCACHE"); cache != "" {
		return filepath.Join(filepath.Dir(cache), "kit-pending")
	}
	return ""
}

func claim() ([]*account, []string) {
	directory := pendingDir()
	if directory == "" || os.Getenv("CONTROL_URL") == "" {
		return nil, nil
	}
	registry.Lock()
	own := journal
	registry.Unlock()
	names, _ := filepath.Glob(filepath.Join(directory, "*.json"))
	stale, _ := filepath.Glob(filepath.Join(directory, "*.claimed"))
	var accounts []*account
	var claimed []string
	for _, name := range append(names, stale...) {
		info, err := os.Stat(name)
		if err != nil || time.Since(info.ModTime()) < deferAge || filepath.Base(name) == own+".json" {
			continue
		}
		taken := filepath.Join(directory, fmt.Sprintf("%s-%s.claimed", own, Token(4)))
		if os.Rename(name, taken) != nil {
			continue
		}
		now := time.Now()
		os.Chtimes(taken, now, now)
		claimed = append(claimed, taken)
		data, err := os.ReadFile(taken)
		if err != nil {
			continue
		}
		var stored []*account
		if json.Unmarshal(data, &stored) == nil {
			accounts = append(accounts, stored...)
		}
	}
	return accounts, claimed
}

func handOver() (int, error) {
	registry.Lock()
	defer registry.Unlock()
	kept := len(registry.accounts)
	if kept > 0 && pendingDir() == "" {
		registry.err = fmt.Errorf("no directory for record files")
	}
	persist()
	err := registry.err
	registry.accounts, registry.err = nil, nil
	journal = fmt.Sprintf("%d-%s", time.Now().UnixNano(), Token(4))
	return kept, err
}

type sweeper struct {
	ctx    context.Context
	client *http.Client
	base   string
	origin string
	csrf   string
}

func (s *sweeper) call(method, path string, body, into any) (int, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(s.ctx, method, s.base+path, reader)
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", s.origin)
		if s.csrf != "" {
			req.Header.Set("X-CSRF-Token", s.csrf)
		}
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, err
	}
	if into != nil && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, into); err != nil {
			return 0, err
		}
	}
	return resp.StatusCode, nil
}

func (s *sweeper) secondStep(a *account) (bool, error) {
	var codes []string
	if secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(a.Secret, "=")); err == nil && len(secret) > 0 {
		step := authn.TOTPStepAt(time.Now())
		codes = append(codes, authn.TOTPCode(secret, step), authn.TOTPCode(secret, step+1))
	}
	for i := len(a.Codes) - 1; i >= 0 && i >= len(a.Codes)-2; i-- {
		codes = append(codes, a.Codes[i])
	}
	for _, code := range codes {
		var verified struct {
			CSRF string `json:"csrf_token"`
		}
		status, err := s.call(http.MethodPost, "/api/v1/auth/mfa/verify", map[string]string{"code": code}, &verified)
		if err != nil {
			return false, err
		}
		if status == http.StatusOK && verified.CSRF != "" {
			s.csrf = verified.CSRF
			return true, nil
		}
	}
	return false, nil
}

func (s *sweeper) verify(a *account) (bool, error) {
	if a.Hooks == "" {
		return false, nil
	}
	cfg, err := tlsx.Client(os.Getenv("SECRETS_DIR"), "control", true)
	if err != nil {
		return false, nil
	}
	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, a.Hooks+"/__test/mailbox?to="+url.QueryEscape(a.Email), nil)
	if err != nil {
		return false, err
	}
	resp, err := Client(cfg).Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var page struct {
		Items []Mail `json:"items"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&page) != nil {
		return false, nil
	}
	for _, mail := range page.Items {
		match := mailToken.FindStringSubmatch(mail.Body)
		if mail.Kind != "verify" || match == nil {
			continue
		}
		status, err := s.call(http.MethodPost, "/api/v1/auth/verify-email", map[string]string{"token": match[1], "password": a.Password}, nil)
		if err != nil {
			return false, err
		}
		if status == http.StatusOK {
			return true, nil
		}
	}
	return false, nil
}

func (s *sweeper) remove(a *account) (Summary, error) {
	var login struct {
		CSRF string `json:"csrf_token"`
		MFA  bool   `json:"mfa_required"`
	}
	credentials := map[string]string{"email": a.Email, "password": a.Password}
	status, err := s.call(http.MethodPost, "/api/v1/auth/login", credentials, &login)
	if err != nil {
		return Summary{}, err
	}
	if status == http.StatusUnauthorized {
		verified, err := s.verify(a)
		if err != nil {
			return Summary{}, err
		}
		if verified {
			if status, err = s.call(http.MethodPost, "/api/v1/auth/login", credentials, &login); err != nil {
				return Summary{}, err
			}
		}
	}
	if status != http.StatusOK {
		return Summary{Refused: 1}, nil
	}
	s.csrf = login.CSRF
	if login.MFA {
		passed, err := s.secondStep(a)
		if err != nil {
			return Summary{}, err
		}
		if !passed {
			return Summary{Refused: 1}, nil
		}
	}
	var session struct {
		Memberships []struct {
			OrganizationID string `json:"organization_id"`
			Slug           string `json:"slug"`
			Role           string `json:"role"`
		} `json:"memberships"`
	}
	status, err = s.call(http.MethodGet, "/api/v1/auth/session", nil, &session)
	if err != nil {
		return Summary{}, err
	}
	if status != http.StatusOK {
		return Summary{Refused: 1}, nil
	}
	var out Summary
	for _, membership := range session.Memberships {
		if membership.Role != "owner" {
			continue
		}
		status, err = s.call(http.MethodDelete, "/api/v1/orgs/"+membership.OrganizationID, map[string]string{"confirm_slug": membership.Slug, "reason": sweepReason}, nil)
		if err != nil {
			return out, err
		}
		switch status {
		case http.StatusOK:
			out.Deleted++
		case http.StatusNotFound:
			out.Gone++
		default:
			out.Refused++
		}
	}
	if out == (Summary{}) {
		out.Gone = 1
	}
	s.call(http.MethodPost, "/api/v1/auth/logout", map[string]string{}, nil)
	return out, nil
}

func Sweep(limit time.Duration) Summary {
	accounts := drain()
	stored, claimed := claim()
	accounts = append(accounts, stored...)
	defer func() {
		for _, name := range claimed {
			os.Remove(name)
		}
	}()
	var total Summary
	if len(accounts) == 0 {
		return total
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cfg, tlsErr := tlsx.Client(os.Getenv("SECRETS_DIR"), "control", false)
	queue := make(chan *account)
	var lock sync.Mutex
	var late []*account
	var workers sync.WaitGroup
	for range min(sweepWorkers, len(accounts)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for a := range queue {
				var done Summary
				err := tlsErr
				if err == nil {
					err = ctx.Err()
				}
				if err == nil {
					jar, _ := cookiejar.New(nil)
					transport := &http.Transport{TLSClientConfig: cfg.Clone(), DisableKeepAlives: true}
					s := &sweeper{ctx: ctx, base: a.Base, origin: a.Origin, client: &http.Client{Timeout: 20 * time.Second, Jar: jar, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
					done, err = s.remove(a)
				}
				lock.Lock()
				total.Deleted += done.Deleted
				total.Gone += done.Gone
				total.Refused += done.Refused
				switch {
				case err == nil:
				case ctx.Err() != nil:
					total.TimedOut++
					late = append(late, a)
				default:
					total.Refused++
				}
				lock.Unlock()
			}
		}()
	}
	for _, a := range accounts {
		queue <- a
	}
	close(queue)
	workers.Wait()
	registry.Lock()
	for _, a := range late {
		if a.Tries++; a.Tries < sweepTries {
			registry.accounts = append(registry.accounts, a)
		}
	}
	persist()
	registry.Unlock()
	return total
}

func run(m runner, deferred bool) int {
	code := m.Run()
	var total Summary
	if !deferred {
		total = Sweep(sweepLimit)
	}
	kept, err := handOver()
	total.Deferred = kept
	if total != (Summary{}) {
		fmt.Fprintf(os.Stderr, "kit sweep: %d organisations deleted, %d already gone, %d refused, %d timed out, %d kept for a later run\n", total.Deleted, total.Gone, total.Refused, total.TimedOut, total.Deferred)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "kit sweep: records could not be kept for a later run: %v\n", err)
	}
	return code
}

func Main(m *testing.M) {
	os.Exit(run(m, false))
}

func MainDeferred(m *testing.M) {
	os.Exit(run(m, true))
}
