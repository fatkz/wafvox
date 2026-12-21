package adapter

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"wafcore/internal/httpx"
	"wafcore/internal/ids"
)

const (
	failClosed  = "closed"
	failMinimal = "minimal"
	maxPath     = 2048
)

type RouteRule struct {
	Method        string `json:"method"`
	Path          string `json:"path"`
	OnFailure     string `json:"on_failure"`
	CheckResponse bool   `json:"check_response"`
}

type Config struct {
	DecisionURLs  []string
	Client        *http.Client
	Next          http.Handler
	Routes        []RouteRule
	DecideTimeout time.Duration
	MaxBody       int
	OutcomeQueue  int
	Now           func() time.Time
	NewID         func(prefix string) string
}

type Metrics struct {
	Requests          uint64
	Allowed           uint64
	Blocked           uint64
	RateLimited       uint64
	LocalBlocks       uint64
	DecisionFailures  uint64
	FailClosed        uint64
	Degraded          uint64
	OutcomeSent       uint64
	OutcomeDropped    uint64
	OutcomeRejected   uint64
	ResponseHeld      uint64
	ResponseUnchecked uint64
}

type counters struct {
	requests          atomic.Uint64
	allowed           atomic.Uint64
	blocked           atomic.Uint64
	rateLimited       atomic.Uint64
	localBlocks       atomic.Uint64
	decisionFailures  atomic.Uint64
	failClosed        atomic.Uint64
	degraded          atomic.Uint64
	outcomeSent       atomic.Uint64
	outcomeDropped    atomic.Uint64
	outcomeRejected   atomic.Uint64
	responseHeld      atomic.Uint64
	responseUnchecked atomic.Uint64
}

type routeKey struct {
	method string
	path   string
}

type route struct {
	minimal bool
	check   bool
}

type Adapter struct {
	client      *http.Client
	next        http.Handler
	decideURLs  []string
	checkURLs   []string
	outcomeURLs []string
	routes      map[routeKey]route
	timeout     time.Duration
	maxBody     int
	now         func() time.Time
	newID       func(string) string
	decideTurn  atomic.Uint32
	checkTurn   atomic.Uint32
	outcomeTurn atomic.Uint32
	stats       counters
	queue       chan outcome
	gate        sync.RWMutex
	closed      bool
	stop        chan struct{}
	done        chan struct{}
	work        context.Context
	halt        context.CancelFunc
	once        sync.Once
}

func allowedMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions:
		return true
	}
	return false
}

func New(cfg Config) (*Adapter, error) {
	if cfg.Next == nil {
		return nil, errors.New("next handler is not configured")
	}
	if len(cfg.DecisionURLs) == 0 {
		return nil, errors.New("decision URL is not configured")
	}
	a := &Adapter{
		client:  cfg.Client,
		next:    cfg.Next,
		routes:  make(map[routeKey]route, len(cfg.Routes)),
		timeout: cfg.DecideTimeout,
		maxBody: cfg.MaxBody,
		now:     cfg.Now,
		newID:   cfg.NewID,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	for _, raw := range cfg.DecisionURLs {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, errors.New("invalid decision URL")
		}
		base := strings.TrimRight(raw, "/")
		a.decideURLs = append(a.decideURLs, base+"/v1/decide")
		a.checkURLs = append(a.checkURLs, base+"/v1/check-response")
		a.outcomeURLs = append(a.outcomeURLs, base+"/v1/outcomes")
	}
	for _, rule := range cfg.Routes {
		if !allowedMethod(rule.Method) {
			return nil, errors.New("invalid route method")
		}
		if rule.Path == "" || rule.Path[0] != '/' || len(rule.Path) > maxPath || strings.ContainsAny(rule.Path, "?#") {
			return nil, errors.New("invalid route path")
		}
		if rule.OnFailure != "" && rule.OnFailure != failClosed && rule.OnFailure != failMinimal {
			return nil, errors.New("invalid route failure policy")
		}
		key := routeKey{method: rule.Method, path: rule.Path}
		if _, seen := a.routes[key]; seen {
			return nil, errors.New("route is defined more than once")
		}
		a.routes[key] = route{minimal: rule.OnFailure == failMinimal, check: rule.CheckResponse}
	}
	if a.client == nil {
		a.client = &http.Client{}
	}
	if a.timeout <= 0 {
		a.timeout = 300 * time.Millisecond
	}
	if a.maxBody <= 0 {
		a.maxBody = 48 << 10
	}
	if a.now == nil {
		a.now = time.Now
	}
	if a.newID == nil {
		a.newID = ids.New
	}
	size := cfg.OutcomeQueue
	if size <= 0 {
		size = 1024
	}
	a.queue = make(chan outcome, size)
	a.work, a.halt = context.WithCancel(context.Background())
	go a.run()
	return a, nil
}

func (a *Adapter) Metrics() Metrics {
	return Metrics{
		Requests:          a.stats.requests.Load(),
		Allowed:           a.stats.allowed.Load(),
		Blocked:           a.stats.blocked.Load(),
		RateLimited:       a.stats.rateLimited.Load(),
		LocalBlocks:       a.stats.localBlocks.Load(),
		DecisionFailures:  a.stats.decisionFailures.Load(),
		FailClosed:        a.stats.failClosed.Load(),
		Degraded:          a.stats.degraded.Load(),
		OutcomeSent:       a.stats.outcomeSent.Load(),
		OutcomeDropped:    a.stats.outcomeDropped.Load(),
		OutcomeRejected:   a.stats.outcomeRejected.Load(),
		ResponseHeld:      a.stats.responseHeld.Load(),
		ResponseUnchecked: a.stats.responseUnchecked.Load(),
	}
}

func (a *Adapter) local(w http.ResponseWriter, origin string, status int, reason, field, id string) {
	a.stats.localBlocks.Add(1)
	httpx.WriteBlock(w, origin, status, reason, field, id)
}

func (a *Adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer httpx.Drain(r)
	a.stats.requests.Add(1)
	id := a.newID("req_")
	w.Header().Set("X-Request-Id", id)
	if !allowedMethod(r.Method) {
		a.local(w, "policy", http.StatusForbidden, "METHOD_NOT_ALLOWED", "", id)
		return
	}
	path, rawQuery, _ := strings.Cut(r.RequestURI, "?")
	if path == "" || path[0] != '/' || len(path) > maxPath || strings.IndexByte(path, '#') >= 0 || !utf8.ValidString(path) {
		a.local(w, "validation", http.StatusBadRequest, "PATH_MALFORMED", "path", id)
		return
	}
	pairs, ok := parseQuery(rawQuery)
	if !ok {
		a.local(w, "validation", http.StatusBadRequest, "QUERY_MALFORMED", "query", id)
		return
	}
	coverage, body := a.inspectBody(r)
	payload := encodeCheck(id, hostOf(r.Host), r.Method, path, pairs, socketAddress(r.RemoteAddr), coverage, body)
	rule := a.routes[routeKey{method: r.Method, path: path}]
	verdict, ok := a.decide(r.Context(), id, payload)
	if !ok {
		a.unavailable(w, r, id, rule, coverage, rawQuery, pairs)
		return
	}
	switch verdict.Action {
	case "block":
		a.stats.blocked.Add(1)
		httpx.WriteBlock(w, verdict.Origin, *verdict.ClientStatus, verdict.ReasonCode, verdict.Field, id)
		a.enqueue(verdict.DecisionID, id, "block", *verdict.ClientStatus)
	case "rate_limit":
		a.stats.rateLimited.Add(1)
		httpx.WriteRateLimited(w, *verdict.RetryAfter, id)
		a.enqueue(verdict.DecisionID, id, "rate_limit", http.StatusTooManyRequests)
	default:
		a.forward(w, r, id, verdict.DecisionID, rule)
	}
}

func (a *Adapter) unavailable(w http.ResponseWriter, r *http.Request, id string, rule route, coverage, rawQuery string, pairs []pair) {
	a.stats.decisionFailures.Add(1)
	if !rule.minimal {
		a.stats.failClosed.Add(1)
		httpx.WriteUnavailable(w, 2, id)
		return
	}
	if !degradable(coverage, rawQuery, pairs) {
		a.local(w, "validation", http.StatusBadRequest, "DEGRADED_GUARD", "query", id)
		return
	}
	a.stats.degraded.Add(1)
	w.Header().Set("X-Waf-Degraded", "1")
	a.next.ServeHTTP(w, r)
}

func (a *Adapter) forward(w http.ResponseWriter, r *http.Request, id, decisionID string, rule route) {
	a.stats.allowed.Add(1)
	sent := 0
	responseID, responseApplied := "", ""
	defer func() {
		if sent == 0 {
			a.enqueue(decisionID, id, "failed", 0)
			return
		}
		a.enqueue(decisionID, id, "allow", sent)
		if responseID != "" {
			a.enqueue(responseID, id, responseApplied, sent)
		}
	}()
	if !rule.check {
		t := tracker{ResponseWriter: w}
		a.next.ServeHTTP(&t, r)
		sent = t.status
		return
	}
	c := capture{dst: w, stats: &a.stats}
	a.next.ServeHTTP(&c, r)
	sent, responseID, responseApplied = a.settle(r.Context(), &c, id, decisionID, rule)
}

func (a *Adapter) settle(ctx context.Context, c *capture, id, decisionID string, rule route) (int, string, string) {
	if c.streaming || c.status == 0 {
		return c.status, "", ""
	}
	if !jsonObject(c.buf) {
		c.release()
		return c.status, "", ""
	}
	verdict, ok := a.checkResponse(ctx, id, decisionID, c.status, c.buf)
	hold := !rule.minimal
	if ok {
		hold = verdict.Action == "hold"
	} else {
		a.stats.decisionFailures.Add(1)
	}
	if !hold {
		c.flush()
		return c.status, verdict.DecisionID, "forward"
	}
	a.stats.responseHeld.Add(1)
	c.buf = nil
	header := c.dst.Header()
	clear(header)
	header.Set("X-Request-Id", id)
	httpx.ClientProblem(c.dst, http.StatusBadGateway, "response_withheld", "", "", id)
	return http.StatusBadGateway, verdict.DecisionID, "hold"
}
