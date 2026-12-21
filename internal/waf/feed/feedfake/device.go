package feedfake

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	Basic  = "basic"
	Bearer = "bearer"

	maxBody = 64 << 20
)

var (
	ErrOffline      = errors.New("device is offline")
	ErrUnconfigured = errors.New("the device's list address is not set")
	ErrInsecure     = errors.New("credentials are sent only to an https address")
	ErrAuth         = errors.New("list server rejected the device credentials")
	ErrMissing      = errors.New("list was not found on the server")
	ErrServer       = errors.New("list server could not respond")
	ErrContract     = errors.New("list response does not follow the publishing contract")
)

type Kind int

const (
	Skip Kind = iota
	Load
	Invalid
)

type Entry struct {
	From netip.Addr
	To   netip.Addr
}

func (e Entry) Contains(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.BitLen() == e.From.BitLen() && e.From.Compare(ip) <= 0 && ip.Compare(e.To) <= 0
}

func Span(token string) (Entry, bool) {
	if from, to, ok := strings.Cut(token, "-"); ok {
		low, err1 := netip.ParseAddr(from)
		high, err2 := netip.ParseAddr(to)
		if err1 != nil || err2 != nil || low.Zone() != "" || high.Zone() != "" || low.BitLen() != high.BitLen() || low.Compare(high) > 0 {
			return Entry{}, false
		}
		return Entry{From: low, To: high}, true
	}
	if strings.Contains(token, "/") {
		network, err := netip.ParsePrefix(token)
		if err != nil {
			return Entry{}, false
		}
		network = network.Masked()
		raw := network.Addr().AsSlice()
		for bit := network.Bits(); bit < len(raw)*8; bit++ {
			raw[bit/8] |= 1 << (7 - bit%8)
		}
		last, _ := netip.AddrFromSlice(raw)
		return Entry{From: network.Addr(), To: last}, true
	}
	addr, err := netip.ParseAddr(token)
	if err != nil || addr.Zone() != "" {
		return Entry{}, false
	}
	return Entry{From: addr, To: addr}, true
}

type Rules struct {
	Product    string
	Scheme     string
	Agent      string
	Parse      func(line string) (Entry, Kind)
	Capacity   int
	SecureOnly bool
	AuthClears bool
}

type Option func(*Device)

func WithPrefix(prefix string) Option {
	return func(d *Device) { d.prefix = strings.TrimRight(prefix, "/") }
}

type State struct {
	Product   string    `json:"product"`
	Version   int64     `json:"version"`
	ETag      string    `json:"etag"`
	FetchedAt time.Time `json:"fetched_at"`
	Cached    []string  `json:"cached"`
	Enforced  []string  `json:"enforced"`
	Invalid   int       `json:"invalid_lines"`
	Overflow  int       `json:"overflow"`
	Requests  int       `json:"requests"`
	Downloads int       `json:"downloads"`
	Unchanged int       `json:"unchanged"`
	Outcome   string    `json:"outcome"`
	Offline   bool      `json:"offline"`
	Stale     bool      `json:"stale"`
	Policy    bool      `json:"policy"`
}

type Device struct {
	mu        sync.Mutex
	now       func() time.Time
	rules     Rules
	prefix    string
	client    *http.Client
	address   string
	name      string
	secret    string
	scheme    string
	capacity  int
	offline   bool
	stale     bool
	policy    bool
	plain     bool
	denied    bool
	etag      string
	version   int64
	fetchedAt time.Time
	lines     []string
	entries   []Entry
	invalid   int
	overflow  int
	requests  int
	downloads int
	unchanged int
	outcome   string
}

func New(now func() time.Time, rules Rules, options ...Option) *Device {
	d := &Device{
		now: now, rules: rules, scheme: rules.Scheme, capacity: rules.Capacity, policy: true, outcome: "NEVER_FETCHED",
		client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	for _, option := range options {
		option(d)
	}
	return d
}

func (d *Device) Configure(address, name, secret string) {
	d.mu.Lock()
	d.address, d.name, d.secret = address, name, secret
	d.mu.Unlock()
}

func (d *Device) SetCredentials(name, secret string) {
	d.mu.Lock()
	d.name, d.secret = name, secret
	d.mu.Unlock()
}

func (d *Device) SetClient(client *http.Client) {
	d.mu.Lock()
	d.client = client
	d.mu.Unlock()
}

func (d *Device) SetScheme(scheme string) {
	d.mu.Lock()
	d.scheme = scheme
	d.mu.Unlock()
}

func (d *Device) SetOffline(offline bool) {
	d.mu.Lock()
	d.offline = offline
	d.mu.Unlock()
}

func (d *Device) SetStale(stale bool) {
	d.mu.Lock()
	d.stale = stale
	d.mu.Unlock()
}

func (d *Device) SetPolicy(bound bool) {
	d.mu.Lock()
	d.policy = bound
	d.mu.Unlock()
}

func (d *Device) SetCapacity(entries int) {
	d.mu.Lock()
	d.capacity = entries
	d.mu.Unlock()
}

func (d *Device) AllowPlain() {
	d.mu.Lock()
	d.plain = true
	d.mu.Unlock()
}

func (d *Device) Reset() {
	d.mu.Lock()
	d.etag, d.version, d.fetchedAt, d.lines, d.entries, d.invalid, d.overflow, d.denied, d.outcome = "", 0, time.Time{}, nil, nil, 0, 0, false, "NEVER_FETCHED"
	d.mu.Unlock()
}

func (d *Device) enforcing() bool {
	return d.policy && !(d.denied && d.rules.AuthClears)
}

func (d *Device) Cached() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string{}, d.lines...)
}

func (d *Device) Enforced() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enforcing() {
		return []string{}
	}
	return append([]string{}, d.lines...)
}

func (d *Device) Blocks(ip netip.Addr) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enforcing() {
		return false
	}
	for _, entry := range d.entries {
		if entry.Contains(ip) {
			return true
		}
	}
	return false
}

func (d *Device) State() State {
	d.mu.Lock()
	defer d.mu.Unlock()
	state := State{
		Product: d.rules.Product, Version: d.version, ETag: d.etag, FetchedAt: d.fetchedAt, Cached: append([]string{}, d.lines...), Enforced: []string{},
		Invalid: d.invalid, Overflow: d.overflow, Requests: d.requests, Downloads: d.downloads, Unchanged: d.unchanged, Outcome: d.outcome,
		Offline: d.offline, Stale: d.stale, Policy: d.policy,
	}
	if d.enforcing() {
		state.Enforced = append(state.Enforced, d.lines...)
	}
	return state
}

func (d *Device) fail(outcome string, err error) error {
	d.mu.Lock()
	d.outcome = outcome
	d.mu.Unlock()
	return err
}

func (d *Device) Refresh(ctx context.Context) error {
	d.mu.Lock()
	address, name, secret, scheme, client, etag := d.address, d.name, d.secret, d.scheme, d.client, d.etag
	stale, offline, plain := d.stale, d.offline, d.plain
	d.mu.Unlock()
	if stale {
		return nil
	}
	if offline {
		return d.fail("OFFLINE", ErrOffline)
	}
	target, err := url.Parse(address)
	if err != nil || target.Host == "" || (target.Scheme != "http" && target.Scheme != "https") {
		return d.fail("UNCONFIGURED", ErrUnconfigured)
	}
	if d.rules.SecureOnly && secret != "" && target.Scheme != "https" && !plain {
		return d.fail("INSECURE_SOURCE", ErrInsecure)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return d.fail("UNCONFIGURED", ErrUnconfigured)
	}
	if secret != "" {
		if scheme == Bearer {
			request.Header.Set("Authorization", "Bearer "+secret)
		} else {
			request.SetBasicAuth(name, secret)
		}
	}
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	if d.rules.Agent != "" {
		request.Header.Set("User-Agent", d.rules.Agent)
	}
	d.mu.Lock()
	d.requests++
	d.mu.Unlock()
	response, err := client.Do(request)
	if err != nil {
		return d.fail("UNREACHABLE", ErrServer)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
		return d.load(response)
	case http.StatusNotModified:
		return d.confirm(response, etag)
	case http.StatusUnauthorized, http.StatusForbidden:
		d.mu.Lock()
		d.denied = true
		d.mu.Unlock()
		return d.fail("AUTH_FAILED", ErrAuth)
	case http.StatusNotFound:
		return d.fail("NOT_FOUND", ErrMissing)
	}
	return d.fail("HTTP_"+strconv.Itoa(response.StatusCode), ErrServer)
}

func (d *Device) confirm(response *http.Response, etag string) error {
	version, err := strconv.ParseInt(response.Header.Get("X-Feed-Version"), 10, 64)
	if etag == "" || response.Header.Get("ETag") != etag || err != nil || version < 1 {
		return d.fail("CONTRACT_VIOLATION", ErrContract)
	}
	d.mu.Lock()
	d.version, d.fetchedAt, d.denied, d.outcome = version, d.now(), false, "NOT_MODIFIED"
	d.unchanged++
	d.mu.Unlock()
	return nil
}

func (d *Device) load(response *http.Response) error {
	body, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		return d.fail("TRUNCATED", ErrServer)
	}
	sum := sha256.Sum256(body)
	etag := response.Header.Get("ETag")
	version, err := strconv.ParseInt(response.Header.Get("X-Feed-Version"), 10, 64)
	text := string(body)
	switch {
	case len(body) > maxBody,
		err != nil || version < 1,
		etag != `"`+hex.EncodeToString(sum[:])+`"`,
		response.Header.Get("Content-Type") != "text/plain; charset=utf-8",
		response.Header.Get("Cache-Control") != "no-store",
		strings.Contains(text, "\r"),
		text != "" && !strings.HasSuffix(text, "\n"):
		return d.fail("CONTRACT_VIOLATION", ErrContract)
	}
	var rows []string
	if text != "" {
		rows = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	lines := make([]string, 0, len(rows))
	entries := make([]Entry, 0, len(rows))
	invalid, overflow := 0, 0
	for _, row := range rows {
		entry, kind := d.rules.Parse(row)
		switch {
		case kind == Invalid:
			invalid++
		case kind == Load && len(entries) >= d.capacity:
			overflow++
		case kind == Load:
			lines = append(lines, row)
			entries = append(entries, entry)
		}
	}
	d.etag, d.version, d.fetchedAt, d.lines, d.entries, d.invalid, d.overflow, d.denied, d.outcome = etag, version, d.now(), lines, entries, invalid, overflow, false, "DOWNLOADED"
	d.downloads++
	return nil
}

type knobs struct {
	Offline *bool `json:"offline"`
	Stale   *bool `json:"stale"`
	Policy  *bool `json:"policy"`
}

func (d *Device) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+d.prefix+"/state", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(d.State())
	})
	mux.HandleFunc("POST "+d.prefix+"/refresh", func(w http.ResponseWriter, r *http.Request) {
		status := http.StatusOK
		if err := d.Refresh(r.Context()); err != nil {
			status = http.StatusBadGateway
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(d.State())
	})
	mux.HandleFunc("PUT "+d.prefix+"/knobs", func(w http.ResponseWriter, r *http.Request) {
		var in knobs
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&in); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		d.mu.Lock()
		if in.Offline != nil {
			d.offline = *in.Offline
		}
		if in.Stale != nil {
			d.stale = *in.Stale
		}
		if in.Policy != nil {
			d.policy = *in.Policy
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(d.State())
	})
	return mux
}
