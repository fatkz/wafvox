package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/httpx"
	"wafcore/internal/ids"
	"wafcore/internal/offence"
	"wafcore/internal/policy"
	"wafcore/internal/sampler"
	"wafcore/internal/session"
	"wafcore/internal/telemetry"
	"wafcore/internal/usage"
)

type Options struct {
	Target         *url.URL
	Transport      http.RoundTripper
	RecordCapacity int
	Sessions       *Sessions
	Enforcer       offence.Enforcer
	Now            func() time.Time
	Withheld       func(Record)
	Uploads        *Uploads
	Sampler        Sampler
	Usage          *usage.Meter
	Events         *usage.Events
	Streams        StreamOptions
	Limiter        engine.Limiter
	Unseen         *Unseen
	Judge          *Judge
	ScanMemo       bool
}

type Sampler interface {
	Active() bool
	Wants(action, wouldAction, origin string) (string, bool)
	Offer(c sampler.Candidate, trigger string) bool
}

type Sessions struct {
	Keys   session.Keys
	Deny   *session.Denylist
	Revoke func(ref string, until time.Time)
}

type visit struct {
	current    session.Session
	ref        string
	valid      bool
	minted     bool
	navigation bool
	cookie     string
	event      string
}

type Record struct {
	RequestID     string    `json:"request_id"`
	DecisionID    string    `json:"decision_id"`
	RouteID       string    `json:"route_id"`
	PolicyVersion string    `json:"policy_version"`
	Mode          string    `json:"mode"`
	Action        string    `json:"action"`
	WouldAction   string    `json:"would_action"`
	Origin        string    `json:"origin"`
	Severity      string    `json:"severity"`
	ReasonCode    string    `json:"reason_code"`
	RuleID        string    `json:"rule_id,omitempty"`
	Field         string    `json:"field,omitempty"`
	ClientStatus  int       `json:"client_status,omitempty"`
	Applied       string    `json:"applied"`
	HTTPStatus    int       `json:"http_status"`
	ClientSource  string    `json:"client_source"`
	ClientAddress string    `json:"client_address,omitempty"`
	EngineNS      int64     `json:"engine_ns"`
	UpstreamNS    int64     `json:"upstream_ns"`
	TotalNS       int64     `json:"total_ns"`
	At            time.Time `json:"at"`
	ShadowVersion string    `json:"shadow_version,omitempty"`
	ShadowRoute   string    `json:"shadow_route,omitempty"`
	ShadowAction  string    `json:"shadow_action,omitempty"`
	ShadowReason  string    `json:"shadow_reason,omitempty"`
	ShadowNS      int64     `json:"shadow_ns,omitempty"`
	SessionRef    string    `json:"session_ref,omitempty"`
	Enforcement   string    `json:"enforcement,omitempty"`
	RestrictionID string    `json:"restriction_id,omitempty"`
	ModelState    string    `json:"model_state,omitempty"`

	ModelDecision *ModelDecision `json:"model_decision,omitempty"`

	ResponseAction string `json:"response_action,omitempty"`
	ResponseWould  string `json:"response_would,omitempty"`
	ResponseReason string `json:"response_reason,omitempty"`
	ResponseField  string `json:"response_field,omitempty"`

	UploadFiles int    `json:"upload_files,omitempty"`
	UploadState string `json:"upload_state,omitempty"`
	UploadJob   string `json:"upload_job,omitempty"`
}

const shards = 16

type shard struct {
	mu    sync.Mutex
	ring  []Record
	index map[string]int
	next  int
}

type records struct {
	seed   maphash.Seed
	shards [shards]shard
}

func newRecords(capacity int) *records {
	if capacity < shards {
		capacity = shards
	}
	r := &records{seed: maphash.MakeSeed()}
	for i := range r.shards {
		r.shards[i].ring = make([]Record, capacity/shards)
		r.shards[i].index = make(map[string]int, capacity/shards)
	}
	return r
}

func (r *records) shardOf(id string) *shard {
	return &r.shards[maphash.String(r.seed, id)%shards]
}

func (r *records) put(rec Record) {
	s := r.shardOf(rec.RequestID)
	s.mu.Lock()
	if old := s.ring[s.next].RequestID; old != "" {
		delete(s.index, old)
	}
	s.ring[s.next] = rec
	s.index[rec.RequestID] = s.next
	s.next = (s.next + 1) % len(s.ring)
	s.mu.Unlock()
}

func (r *records) get(id string) (Record, bool) {
	s := r.shardOf(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	position, ok := s.index[id]
	if !ok {
		return Record{}, false
	}
	return s.ring[position], true
}

type outcome int

const (
	allowPolicy outcome = iota
	blockValidation
	blockSecurity
	blockPolicy
	observed
	blockRestriction
	rateLimited
	outcomes
)

var outcomeLabels = [outcomes]string{
	`action="allow",origin="policy"`,
	`action="block",origin="validation"`,
	`action="block",origin="security"`,
	`action="block",origin="policy"`,
	`action="allow",origin="observed"`,
	`action="block",origin="active_restriction"`,
	`action="rate_limit",origin="quota"`,
}

type metrics struct {
	requests  [outcomes]atomic.Uint64
	failed    atomic.Uint64
	misdirect atomic.Uint64
	unready   atomic.Uint64
	shadow    [3]atomic.Uint64
	replies   [replyResults][replyReasons]atomic.Uint64
	uploads   uploadCounters
	engine    *telemetry.Histogram
	request   *telemetry.Histogram
	overhead  *telemetry.Histogram
	upstream  *telemetry.Histogram
}

const (
	shadowSame = iota
	shadowDiffers
	shadowSkipped
)

var shadowLabels = [3]string{"same", "differs", "skipped"}

type Gateway struct {
	snapshot atomic.Pointer[engine.Snapshot]
	shadow   atomic.Pointer[engine.Snapshot]
	proxy    *httputil.ReverseProxy
	records  *records
	metrics  metrics
	sessions *Sessions
	enforcer offence.Enforcer
	now      func() time.Time
	alert    func(Record)
	uploads  *Uploads
	sampler  Sampler
	usage    *usage.Meter
	events   *usage.Events
	limiter  engine.Limiter
	jobs     chan *pending
	streams  *streams
	unseen   *Unseen
	judge    *judge
	dry      bool
	scanMemo bool
}

type exchange struct {
	id       string
	started  time.Time
	upstream time.Duration
	failed   bool
	held     bool
	snap     *engine.Snapshot
	route    string
	reply    replyRecord
	trusted  bool
	address  string
	proto    string
	host     string
	visit    *visit
	at       time.Time
}

type exchangeKey struct{}

const proxyDrain = 1<<20 + 64<<10

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(data)
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

type timedTransport struct {
	next http.RoundTripper
}

func (t timedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	begin := time.Now()
	resp, err := t.next.RoundTrip(req)
	if ex, ok := req.Context().Value(exchangeKey{}).(*exchange); ok {
		ex.upstream = time.Since(begin)
	}
	return resp, err
}

var strippedHeaders = []string{"X-Request-Id", "X-Decision-Id", "X-Real-Ip", "X-Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "X-Forwarded-Port", "X-Forwarded-Server", "X-Original-Url", "X-Rewrite-Url", "X-Original-Host"}

var recordID = regexp.MustCompile(`^req_[0-9A-Z]{26}$`)

func New(opts Options) (*Gateway, error) {
	if opts.Target == nil || opts.Target.Scheme == "" || opts.Target.Host == "" {
		return nil, errors.New("origin URL is not configured")
	}
	if opts.Transport == nil {
		return nil, errors.New("origin transport is not configured")
	}
	capacity := opts.RecordCapacity
	if capacity <= 0 {
		capacity = 16384
	}
	g := &Gateway{records: newRecords(capacity), sessions: opts.Sessions, enforcer: opts.Enforcer, now: opts.Now, alert: opts.Withheld, sampler: opts.Sampler, usage: opts.Usage, events: opts.Events, scanMemo: opts.ScanMemo}
	g.streams = newStreams(opts.Streams)
	if opts.Uploads != nil && opts.Uploads.Sanitizer != nil {
		g.uploads = opts.Uploads
		if g.uploads.Store != nil {
			backlog := g.uploads.Backlog
			if backlog <= 0 {
				backlog = 64
			}
			g.jobs = make(chan *pending, backlog)
		}
	}
	if g.now == nil {
		g.now = time.Now
	}
	g.limiter = opts.Limiter
	g.unseen = opts.Unseen
	if opts.Judge != nil {
		consulted, err := newJudge(*opts.Judge)
		if err != nil {
			return nil, err
		}
		g.judge = consulted
	}
	if g.sessions != nil && (g.sessions.Deny == nil || g.sessions.Revoke == nil) {
		return nil, errors.New("session revocation list is not configured")
	}
	g.metrics.engine = telemetry.NewHistogram(telemetry.LatencyBounds)
	g.metrics.request = telemetry.NewHistogram(telemetry.LatencyBounds)
	g.metrics.overhead = telemetry.NewHistogram(telemetry.LatencyBounds)
	g.metrics.upstream = telemetry.NewHistogram(telemetry.LatencyBounds)
	target := *opts.Target
	g.proxy = &httputil.ReverseProxy{
		Transport: timedTransport{next: opts.Transport},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(&target)
			pr.Out.Host = pr.In.Host
			for _, name := range strippedHeaders {
				pr.Out.Header.Del(name)
			}
			for name := range pr.Out.Header {
				if strings.HasPrefix(name, "X-Waf-") {
					pr.Out.Header.Del(name)
				}
			}
			pr.SetXForwarded()
			if ex, ok := pr.In.Context().Value(exchangeKey{}).(*exchange); ok {
				pr.Out.Header.Set("X-Request-Id", ex.id)
				pr.Out.Header.Set("X-Forwarded-Proto", ex.proto)
				if ex.trusted {
					if ex.address == "" {
						pr.Out.Header.Del("X-Forwarded-For")
					} else {
						pr.Out.Header.Set("X-Forwarded-For", ex.address)
					}
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("X-Request-Id")
			ex, _ := resp.Request.Context().Value(exchangeKey{}).(*exchange)
			if ex != nil && ex.visit != nil {
				g.settle(ex, resp.Header, resp.StatusCode)
			}
			if ex != nil && ex.snap != nil {
				if err := g.inspect(ex, resp); err != nil {
					return err
				}
			}
			location := resp.Header.Get("Location")
			if location == "" || location[0] == '/' && !strings.HasPrefix(location, "//") {
				return nil
			}
			parsed, err := url.Parse(location)
			if ex == nil || err != nil || !strings.EqualFold(parsed.Host, target.Host) {
				return nil
			}
			parsed.Scheme, parsed.Host = ex.proto, ex.host
			resp.Header.Set("Location", parsed.String())
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			status := http.StatusBadGateway
			label := "bad_gateway"
			var netErr net.Error
			if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout() {
				status, label = http.StatusGatewayTimeout, "gateway_timeout"
			}
			ex, _ := r.Context().Value(exchangeKey{}).(*exchange)
			id := ""
			if ex != nil {
				id = ex.id
				if errors.Is(err, errWithheld) {
					ex.held = true
					httpx.ClientProblem(w, http.StatusBadGateway, "response_withheld", "", "", id)
					return
				}
				ex.failed = true
			}
			httpx.ClientProblem(w, status, label, "", "", id)
		},
	}
	return g, nil
}

func (g *Gateway) arrive(r *http.Request, now time.Time) *visit {
	v := &visit{navigation: session.Navigation(r)}
	token, present := session.Extract(r.Header)
	if present {
		session.Strip(r.Header)
	}
	if token != "" {
		if current, err := g.sessions.Keys.Parse(token, now); err == nil {
			ref := g.sessions.Keys.Ref(current)
			if !g.sessions.Deny.Revoked(ref, now) {
				v.current, v.ref, v.valid = current, ref, true
			}
		}
	}
	if !v.valid && v.navigation {
		if current, minted, err := g.sessions.Keys.Mint(now); err == nil {
			v.current, v.ref, v.valid, v.minted = current, g.sessions.Keys.Ref(current), true, true
			v.cookie = session.SetCookie(minted)
		}
	}
	return v
}

func (g *Gateway) settle(ex *exchange, header http.Header, status int) {
	v := ex.visit
	switch {
	case v.event == "revoke" && status < 400:
		if v.valid && !v.minted {
			g.sessions.Revoke(v.ref, v.current.Deadline())
			v.cookie = session.ClearCookie()
		} else {
			v.cookie = ""
		}
	case v.event == "renew" && status < 400:
		if next, token, err := g.sessions.Keys.Mint(ex.at); err == nil {
			if v.valid && !v.minted {
				g.sessions.Revoke(v.ref, v.current.Deadline())
			}
			v.current, v.cookie = next, session.SetCookie(token)
		}
	case v.valid && !v.minted && v.current.Stale(ex.at) && (v.navigation || session.Private(header)):
		v.cookie = session.SetCookie(g.sessions.Keys.Encode(v.current.Touch(ex.at)))
	}
	if v.cookie != "" {
		header.Add("Set-Cookie", v.cookie)
		session.Protect(header)
	}
}

func (g *Gateway) Swap(next *engine.Snapshot) *engine.Snapshot {
	if g.usage != nil {
		if next == nil {
			g.usage.Bind("", nil)
		} else {
			g.usage.Bind(next.Version(), append(next.RouteIDs(), engine.RouteUnmatched))
		}
	}
	next.Limit(g.limiter, g.now)
	next.ScanMemo(g.scanMemo)
	return g.snapshot.Swap(next)
}

func (g *Gateway) tally(seen *usage.Observation, counted *bool, started time.Time) {
	if *counted {
		seen.Total = time.Since(started)
		g.usage.Observe(*seen)
	}
}

func (g *Gateway) Snapshot() *engine.Snapshot {
	return g.snapshot.Load()
}

func (g *Gateway) SetShadow(next *engine.Snapshot) *engine.Snapshot {
	return g.shadow.Swap(next)
}

func (g *Gateway) Shadow() *engine.Snapshot {
	return g.shadow.Load()
}

func (g *Gateway) observe(shadow *engine.Snapshot, active engine.BodyPlan, req *engine.Request, live engine.Decision, rec *Record) {
	started := time.Now()
	rec.ShadowVersion = shadow.Version()
	plan := shadow.Plan(req.Method, req.RawPath)
	candidate := *req
	switch {
	case plan.Read && (!active.Read || req.BodyState == engine.BodyTooLarge && plan.Limit > active.Limit):
		rec.ShadowAction, rec.ShadowReason = "skipped", "SHADOW_BODY_UNAVAILABLE"
		g.metrics.shadow[shadowSkipped].Add(1)
		return
	case plan.Read && req.BodyState == engine.BodyComplete && len(req.Body) > plan.Limit:
		candidate.Body, candidate.BodyState = nil, engine.BodyTooLarge
	case !plan.Read && active.Read:
		candidate.Body, candidate.BodyState = nil, engine.BodyAbsent
	}
	d := shadow.Decide(&candidate)
	rec.ShadowRoute, rec.ShadowAction, rec.ShadowReason = d.RouteID, d.WouldAction, d.ReasonCode
	rec.ShadowNS = int64(time.Since(started))
	if d.WouldAction == live.WouldAction && d.ReasonCode == live.ReasonCode {
		g.metrics.shadow[shadowSame].Add(1)
	} else {
		g.metrics.shadow[shadowDiffers].Add(1)
	}
}

func (g *Gateway) Ready() error {
	if g.snapshot.Load() == nil {
		return errors.New("no verified policy")
	}
	return nil
}

func remote(addr string) (string, int) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, 0
	}
	number, _ := strconv.Atoi(port)
	return host, number
}

type behind struct {
	gateway *Gateway
}

func (b behind) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.gateway.serve(w, r, true)
}

func (g *Gateway) Behind() http.Handler {
	return behind{gateway: g}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.serve(w, r, false)
}

func asserted(header http.Header) string {
	values := header.Values("X-Forwarded-For")
	if len(values) != 1 {
		return ""
	}
	address, err := netip.ParseAddr(strings.TrimSpace(values[0]))
	if err != nil || address.Zone() != "" {
		return ""
	}
	return address.Unmap().String()
}

func (g *Gateway) serve(w http.ResponseWriter, r *http.Request, trusted bool) {
	if !trusted {
		defer httpx.Drain(r)
	}
	started := time.Now()
	id := ids.NewAt("req_", started)
	w.Header().Set("X-Request-Id", id)
	var seen usage.Observation
	counted := false
	if g.usage != nil {
		defer g.tally(&seen, &counted, started)
	}
	snap := g.snapshot.Load()
	if snap == nil {
		g.metrics.unready.Add(1)
		seen.Class, counted = usage.Unavailable, true
		httpx.ClientProblem(w, http.StatusServiceUnavailable, "unavailable", "", "", id)
		return
	}
	if !snap.Serves(r.Host) {
		g.metrics.misdirect.Add(1)
		httpx.ClientProblem(w, http.StatusMisdirectedRequest, "misdirected_request", "", "", id)
		return
	}
	rawPath, rawQuery, _ := strings.Cut(r.RequestURI, "?")
	address, port := remote(r.RemoteAddr)
	now := g.now()
	ex := &exchange{id: id, started: started, trusted: trusted, address: address, proto: "https", host: r.Host, at: now}
	source := "socket"
	if trusted {
		source, ex.address, port = "trusted_proxy", asserted(r.Header), 0
		if ex.address == "" {
			source = "unverified"
		}
		if r.Header.Get("X-Forwarded-Proto") == "http" {
			ex.proto = "http"
		}
	} else if r.TLS == nil {
		ex.proto = "http"
	}
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if g.sessions != nil {
		ex.visit = g.arrive(r, now)
	}
	req := engine.Request{ID: id, Host: strings.ToLower(host), Method: r.Method, RawPath: rawPath, RawQuery: rawQuery, Proto: r.Proto, RemoteAddr: ex.address, RemotePort: port, Header: r.Header}
	req.HasBody = r.ContentLength != 0
	info, located := snap.Locate(r.Method, rawPath)
	plan := info.Body
	flow := snap.Stream(info.ID)
	sessionRef := ""
	if ex.visit != nil {
		sessionRef, ex.visit.event = ex.visit.ref, info.Session
	}
	req.Session = limitSession(ex.visit)
	verified := ""
	if source != "unverified" {
		verified = ex.address
	}
	if strings.HasPrefix(rawPath, uploadStatusPrefix) {
		g.jobStatus(w, r, rawPath[len(uploadStatusPrefix):], id, g.owners(ex.visit, verified))
		return
	}
	restriction, restricted := "", false
	var d engine.Decision
	if g.enforcer != nil && (located || snap.Learning()) {
		if found, kind, hit := g.enforcer.Restricted(req.Host, r.Method, info.Path, sessionRef, verified, now); hit {
			restriction, restricted = found, true
			route := info.ID
			if !located {
				route = engine.RouteUnmatched
			}
			d = snap.Restricted(id, route, kind+"-restriction-v1")
			plan = engine.BodyPlan{}
		}
	}
	if plan.Read {
		if r.ContentLength > int64(plan.Limit) {
			req.BodyState = engine.BodyTooLarge
		} else {
			data, err := io.ReadAll(io.LimitReader(r.Body, int64(plan.Limit)+1))
			switch {
			case len(data) > plan.Limit:
				req.BodyState = engine.BodyTooLarge
			case err != nil:
				req.BodyState = engine.BodyIncomplete
			case len(data) == 0:
				req.HasBody = false
			default:
				req.Body, req.BodyState = data, engine.BodyComplete
			}
		}
	}
	decided := time.Now()
	if g.dry {
		d = snap.Examine(&req)
	} else if !restricted {
		d = snap.Decide(&req)
	}
	engineTime := time.Since(decided)
	if !located && g.unseen != nil && d.RouteID == engine.RouteUnmatched {
		g.unseen.Offer(r.Method, rawPath, rawQuery, r.Header.Get("Content-Type"), r.ContentLength)
	}
	received := len(req.Body)
	if g.usage != nil {
		seen.Route, seen.Engine = g.usage.Table().Route(d.RouteID), engineTime
	}
	files, uploadState, uploadJob, unavailable := 0, "", "", false
	var opinion *judgement
	if g.judge != nil {
		d, opinion = g.judge.consult(r.Context(), snap, &req, d, r.Method, received, located && !restricted && (d.Upload == nil || g.uploads != nil || d.Mode != engine.ModeEnforce))
		if opinion != nil && opinion.model.Blocked && d.Upload != nil {
			files, d.Upload = len(d.Upload.Files), nil
		}
	}
	if d.Upload != nil {
		files = len(d.Upload.Files)
		enforce := d.Mode == engine.ModeEnforce
		queued := false
		if g.uploads == nil {
			uploadState, unavailable = uploadLabels[uploadFailed], enforce
		} else {
			if enforce {
				uploadJob, queued = g.hold(r.Context(), snap, d, &req, r, ex, verified, info.Path)
			}
			if queued {
				uploadState = uploadLabels[uploadQueued]
			} else {
				checked, clean, err := g.sanitize(r.Context(), snap, d)
				switch {
				case err != nil:
					uploadState, unavailable = uploadLabels[uploadFailed], enforce
					g.metrics.uploads[uploadFailed].Add(1)
				case checked.WouldAction != engine.ActionAllow:
					d, uploadState = checked, uploadLabels[uploadRefused]
					g.metrics.uploads[uploadRefused].Add(1)
				default:
					uploadState = uploadLabels[uploadClean]
					g.metrics.uploads[uploadClean].Add(uint64(files))
					if enforce {
						contentType, body := encode(d, clean)
						req.Body = body
						r.Header.Set("Content-Type", contentType)
					}
				}
			}
		}
	}
	judged := d
	d, crowded := g.admit(flow, r, d)
	unavailable = unavailable || crowded
	rec := Record{
		UploadFiles: files, UploadState: uploadState, UploadJob: uploadJob,
		SessionRef: sessionRef, RestrictionID: restriction,
		RequestID: id, DecisionID: d.DecisionID, RouteID: d.RouteID, PolicyVersion: d.PolicyVersion, Mode: d.Mode,
		Action: d.Action, WouldAction: d.WouldAction, Origin: d.Origin, Severity: d.Severity, ReasonCode: d.ReasonCode,
		RuleID: d.RuleID, Field: d.Field, ClientStatus: d.ClientStatus, EngineNS: int64(engineTime), At: started.UTC(),
		ClientSource: source, ClientAddress: ex.address,
	}
	if shadow := g.shadow.Load(); shadow != nil && !restricted {
		if opinion != nil && opinion.model.Blocked {
			judged.WouldAction, judged.ReasonCode = opinion.would, opinion.reason
		}
		g.observe(shadow, plan, &req, judged, &rec)
	}
	var live *stream
	var kind outcome
	var upstream time.Duration
	neutral := unavailable || uploadJob != ""
	if neutral {
		if ex.visit != nil && ex.visit.cookie != "" {
			w.Header().Add("Set-Cookie", ex.visit.cookie)
		}
		if unavailable {
			rec.Applied, rec.HTTPStatus = "unavailable", http.StatusServiceUnavailable
			seen.Class, counted = usage.Unavailable, true
			httpx.WriteUnavailable(w, uploadRetryAfter, id)
		} else {
			rec.Applied, rec.HTTPStatus = "queued", http.StatusAccepted
			seen.Class, counted = usage.Allowed, true
			writeAccepted(w, uploadJob, id)
		}
	} else if d.Action == engine.ActionRateLimit {
		kind, seen.Class, counted = limited(w, r, &rec, d, ex, info.Body.Limit), usage.RateLimited, true
	} else if d.Action == engine.ActionBlock {
		rec.Applied, rec.HTTPStatus = "block", d.ClientStatus
		if trusted && r.ContentLength != 0 {
			drain := int64(proxyDrain)
			if info.Body.Limit > policy.MaxInspectedBody {
				drain = uploadDrain
			}
			io.CopyN(io.Discard, r.Body, drain)
		}
		switch d.Origin {
		case engine.OriginValidation:
			kind, seen.Class = blockValidation, usage.BlockedValidation
		case engine.OriginSecurity:
			kind, seen.Class = blockSecurity, usage.BlockedSecurity
		case engine.OriginRestriction:
			kind, seen.Class = blockRestriction, usage.BlockedRestriction
		default:
			kind, seen.Class = blockPolicy, usage.BlockedPolicy
		}
		counted = true
		if ex.visit != nil && ex.visit.cookie != "" {
			w.Header().Add("Set-Cookie", ex.visit.cookie)
		}
		httpx.WriteBlock(w, d.Origin, d.ClientStatus, d.ReasonCode, d.Field, id)
	} else if g.dry && !probeForwards(r, flow) {
		rec.Applied = "allow"
	} else {
		seen.Class = usage.Allowed
		if d.WouldAction != engine.ActionAllow {
			kind, seen.Class = observed, usage.Observed
		}
		seen.Forwarded, counted = true, true
		if req.BodyState == engine.BodyComplete {
			r.Body = io.NopCloser(bytes.NewReader(req.Body))
			r.ContentLength = int64(len(req.Body))
			r.TransferEncoding = nil
		}
		if located {
			ex.snap, ex.route = snap, d.RouteID
		}
		writer := &statusWriter{ResponseWriter: w}
		if flow == "" {
			g.proxy.ServeHTTP(writer, r.WithContext(context.WithValue(r.Context(), exchangeKey{}, ex)))
		} else {
			live = g.open(writer, r, ex, flow)
		}
		upstream = ex.upstream
		seen.Upstream, seen.OriginFailed, seen.ResponseHeld = upstream, ex.failed, ex.held
		rec.Applied, rec.HTTPStatus, rec.UpstreamNS = "allow", writer.status, int64(upstream)
		rec.ResponseAction, rec.ResponseWould, rec.ResponseReason, rec.ResponseField = ex.reply.action, ex.reply.would, ex.reply.reason, ex.reply.field
		if ex.failed {
			rec.Applied = "failed"
			g.metrics.failed.Add(1)
		}
		if ex.held && g.alert != nil {
			g.alert(rec)
		}
	}
	if g.enforcer != nil && located && !ex.held && !neutral && (d.WouldAction != engine.ActionAllow || rec.HTTPStatus >= 400) && (opinion == nil || !opinion.model.Blocked) {
		rec.Enforcement = g.enforcer.Report(r.Context(), offence.Event{
			EventID: "evt_" + strings.TrimPrefix(d.DecisionID, "dec_"), RequestID: id, DecisionID: d.DecisionID, At: now, Host: req.Host, Method: r.Method, Route: info.Path, Family: d.Family, Severity: d.Severity,
			Session: sessionRef, IP: verified, IPVerified: verified != "", Mode: d.Mode, Origin: d.Origin, Action: d.Action, Applied: rec.Applied,
		})
	}
	total := time.Since(started)
	rec.TotalNS = int64(total)
	rec.ModelState = g.reviewState(snap, &req, d, r.Method, received, located && !restricted && !neutral)
	if opinion != nil {
		g.judge.finish(opinion, &rec, r.Method)
	}
	g.records.put(rec)
	if g.events != nil && g.events.Wants(seen) {
		g.events.Offer(seen.Route, &usage.Event{
			RequestID: id, DecisionID: d.DecisionID, RouteID: d.RouteID, PolicyVersion: d.PolicyVersion, Mode: d.Mode,
			Action: d.Action, WouldAction: d.WouldAction, Origin: d.Origin, Severity: d.Severity, ReasonCode: d.ReasonCode,
			RuleID: d.RuleID, Field: d.Field, HTTPStatus: rec.HTTPStatus, ClientAddress: rec.ClientAddress,
			SessionRef: sessionRef, At: now.UTC(),
		})
	}
	g.metrics.requests[kind].Add(1)
	g.metrics.engine.Observe(engineTime)
	g.metrics.request.Observe(total)
	g.metrics.overhead.Observe(total - upstream)
	if upstream > 0 {
		g.metrics.upstream.Observe(upstream)
	}
	if live != nil {
		if g.usage != nil {
			g.tally(&seen, &counted, started)
			counted = false
		}
		live.run()
	}
}

func (g *Gateway) Admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /internal/v1/decisions/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		rec, ok := Record{}, false
		if recordID.MatchString(id) {
			rec, ok = g.records.get(id)
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "not_found"})
			return
		}
		json.NewEncoder(w).Encode(rec)
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		for kind, label := range outcomeLabels {
			fmt.Fprintf(w, "waf_requests_total{%s} %d\n", label, g.metrics.requests[kind].Load())
		}
		fmt.Fprintf(w, "waf_upstream_failures_total %d\n", g.metrics.failed.Load())
		fmt.Fprintf(w, "waf_misdirected_requests_total %d\n", g.metrics.misdirect.Load())
		fmt.Fprintf(w, "waf_unready_requests_total %d\n", g.metrics.unready.Load())
		snap := g.snapshot.Load()
		if snap != nil {
			fmt.Fprintf(w, "waf_policy_info{version=%s} 1\n", strconv.Quote(snap.Version()))
		}
		memo := snap.ScanMemoStats()
		fmt.Fprintf(w, "waf_scan_memo_hits_total %d\nwaf_scan_memo_misses_total %d\nwaf_scan_memo_stored_total %d\n", memo.Hits, memo.Misses, memo.Stored)
		if snap := g.shadow.Load(); snap != nil {
			fmt.Fprintf(w, "waf_shadow_policy_info{version=%s} 1\n", strconv.Quote(snap.Version()))
		}
		for kind, label := range shadowLabels {
			fmt.Fprintf(w, "waf_shadow_decisions_total{result=%q} %d\n", label, g.metrics.shadow[kind].Load())
		}
		for result, label := range uploadLabels {
			name := "waf_upload_files_total{result=%q} %d\n"
			if result >= uploadQueued {
				name = "waf_upload_jobs_total{state=%q} %d\n"
			}
			fmt.Fprintf(w, name, label, g.metrics.uploads[result].Load())
		}
		if g.uploads != nil && g.uploads.Store != nil {
			jobs, size := g.uploads.Store.Stats()
			fmt.Fprintf(w, "waf_upload_held_jobs %d\nwaf_upload_held_bytes %d\nwaf_upload_held_files %d\n", jobs, size, g.uploads.Store.Files())
		}
		for result, label := range replyResultLabels {
			for reason, code := range replyReasonLabels {
				if count := g.metrics.replies[result][reason].Load(); count > 0 {
					fmt.Fprintf(w, "waf_response_checks_total{result=%q,reason=%q} %d\n", label, code, count)
				}
			}
		}
		g.metrics.engine.Snapshot().WritePrometheus(w, "waf_engine_duration_seconds", "")
		g.metrics.request.Snapshot().WritePrometheus(w, "waf_request_duration_seconds", "")
		g.metrics.overhead.Snapshot().WritePrometheus(w, "waf_overhead_duration_seconds", "")
		g.metrics.upstream.Snapshot().WritePrometheus(w, "waf_upstream_duration_seconds", "")
		g.streams.write(w)
		if g.unseen != nil {
			g.unseen.write(w)
		}
		if g.judge != nil {
			g.judge.write(w)
		}
	})
	return mux
}
