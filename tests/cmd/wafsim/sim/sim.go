package sim

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/providers/nginxplus/nginxplusfake"
)

const (
	DefaultMethod = "GET"
	DefaultPath   = "/search"
	refPrefix     = "agent://secret/"
)

var (
	ErrUnsupported = errors.New("this provider does not support this knob")
	ErrUnknown     = errors.New("unknown provider")
	ErrInput       = errors.New("knob body is invalid")

	vaultName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)
)

type Options struct {
	BaseURL       string
	Host          string
	Environment   string
	FeedURL       string
	HAProxyListen []string
	HAProxyHost   string
	DeviceClient  *http.Client
	Owner         string
	Feeds         waf.Feeds
	Now           func() time.Time
}

type Variant struct {
	Endpoint string          `json:"endpoint"`
	Template json.RawMessage `json:"template"`
}

type Entry struct {
	Provider   string             `json:"provider"`
	Settings   map[string]string  `json:"settings"`
	Endpoint   string             `json:"endpoint"`
	Template   json.RawMessage    `json:"template,omitempty"`
	RouteScope bool               `json:"route_scope"`
	Evidence   string             `json:"evidence"`
	Async      bool               `json:"async"`
	Variants   map[string]Variant `json:"variants,omitempty"`
}

type Member struct {
	Address   string `json:"address"`
	Marker    string `json:"marker"`
	RemoteRef string `json:"remote_ref"`
	Owner     string `json:"owner"`
}

type State struct {
	Members     []Member `json:"members"`
	Writes      int      `json:"writes"`
	Calls       int      `json:"calls"`
	FeedVersion *int64   `json:"feed_version,omitempty"`
}

type Binding struct {
	Host   string `json:"host"`
	Method string `json:"method"`
	Path   string `json:"path"`
}

type Delay struct {
	Polls   int  `json:"polls"`
	Seconds int  `json:"seconds"`
	Hold    bool `json:"hold"`
	Release bool `json:"release"`
}

type unit struct {
	entry   Entry
	handler http.Handler
	members func() []Member
	counts  func() (writes, calls int)
	version func() int64
	seed    func(prefix netip.Prefix) error
	fail    func(status int, retry string) error
	drop    func() error
	delay   func(delay Delay) error
	revoke  func() error
	restore func() error
	scope   func(binding Binding) error
	restart func() error
	refresh func(ctx context.Context) error
	offline func(offline bool) error
	load    func(members []Member)
	listen  func(addresses []string) ([]string, error)
	close   func()
	bound   Binding

	mu         sync.Mutex
	seeded     map[string]bool
	failLeft   int
	failStatus int
	failRetry  string
}

type Sim struct {
	opts  Options
	now   func() time.Time
	root  string
	pki   *nginxplusfake.PKI
	order []string
	build map[string]func(binding Binding) (*unit, error)

	mu        sync.RWMutex
	units     map[string]*unit
	secrets   map[string][]byte
	material  map[string][]byte
	nodes     []string
	listening bool
}

func token(bytes int) string {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		panic(err)
	}
	return hex.EncodeToString(raw)
}

func ref(name string) string {
	return refPrefix + name
}

func canonical(prefix netip.Prefix) string {
	prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked()
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}
	return prefix.String()
}

func parse(text string) (netip.Prefix, bool) {
	text = strings.TrimSpace(text)
	if prefix, err := netip.ParsePrefix(text); err == nil {
		return prefix.Masked(), true
	}
	if addr, err := netip.ParseAddr(text); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}

func address(text string) string {
	if prefix, ok := parse(text); ok {
		return canonical(prefix)
	}
	return text
}

func cidr(prefix netip.Prefix) string {
	return prefix.Masked().String()
}

func New(options Options) (*Sim, error) {
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Host == "" {
		options.Host = "lab.example.com"
	}
	if options.Environment == "" {
		options.Environment = "test"
	}
	if options.Owner == "" {
		options.Owner = "wafvox:"
	}
	if options.DeviceClient == nil {
		options.DeviceClient = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if len(options.HAProxyListen) == 0 {
		options.HAProxyListen = []string{"127.0.0.1:0", "127.0.0.1:0"}
	}
	if len(options.HAProxyListen) != 2 {
		return nil, errors.New("HAProxy needs exactly two listen addresses")
	}
	base, err := url.Parse(options.BaseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || strings.Trim(base.Path, "/") != "" {
		return nil, errors.New("simulator base URL must have the form https://host[:port]")
	}
	feeds, err := url.Parse(options.FeedURL)
	if err != nil || (feeds.Scheme != "https" && feeds.Scheme != "http") || feeds.Host == "" {
		return nil, errors.New("list feed URL is invalid")
	}
	options.FeedURL = strings.TrimRight(options.FeedURL, "/")
	if (waf.Scope{Environment: options.Environment, Host: options.Host, Method: DefaultMethod, Path: DefaultPath}).Validate() != nil {
		return nil, errors.New("default scope is invalid")
	}
	pki, err := nginxplusfake.NewPKI()
	if err != nil {
		return nil, err
	}
	s := &Sim{
		opts: options, now: options.Now, root: "https://" + base.Host, pki: pki,
		units: map[string]*unit{}, secrets: map[string][]byte{}, material: map[string][]byte{}, nodes: append([]string(nil), options.HAProxyListen...),
	}
	s.build = map[string]func(Binding) (*unit, error){
		"cloudflare":          s.cloudflare,
		"aws_waf":             s.aws,
		"google_cloud_armor":  s.armor,
		"azure_front_door":    s.azure,
		"fastly_edge_acl":     s.fastly,
		"akamai_client_lists": s.akamai,
		"oci_waf":             s.oci,
		"tencent_edgeone":     s.edgeone,
		"nginx_plus":          s.nginx,
		"haproxy":             s.haproxy,
		"crowdsec":            s.crowdsec,
		"fortigate":           s.fortigate,
		"panos":               s.panos,
		"custom_feed":         s.customFeed,
		"custom_rest":         s.customREST,
		"custom_webhook":      s.customWebhook,
	}
	for name := range s.build {
		s.order = append(s.order, name)
	}
	sort.Strings(s.order)
	for _, name := range s.order {
		made, err := s.build[name](s.binding())
		if err != nil {
			return nil, err
		}
		made.entry.Provider, made.bound = name, s.binding()
		made.seeded = map[string]bool{}
		s.units[name] = made
	}
	return s, nil
}

func (s *Sim) binding() Binding {
	return Binding{Host: s.opts.Host, Method: DefaultMethod, Path: DefaultPath}
}

func (s *Sim) secret(name string, make func() []byte) []byte {
	if !vaultName.MatchString(name) {
		panic("invalid vault name: " + name)
	}
	if value, ok := s.secrets[name]; ok {
		return value
	}
	value := make()
	s.secrets[name] = value
	return value
}

func (s *Sim) keep(name string, make func() []byte) []byte {
	if value, ok := s.material[name]; ok {
		return value
	}
	value := make()
	s.material[name] = value
	return value
}

func (s *Sim) text(name string, bytes int) string {
	return string(s.keep(name, func() []byte { return []byte(token(bytes)) }))
}

func (s *Sim) url(suffix string) string {
	return s.root + suffix
}

func (s *Sim) Providers() []string {
	return append([]string(nil), s.order...)
}

func (s *Sim) ClientCAs() *x509.CertPool {
	return s.pki.Roots()
}

func (s *Sim) unit(provider string) (*unit, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	found, ok := s.units[provider]
	return found, ok
}

func (s *Sim) nodeEndpoint() string {
	parts := make([]string, 0, len(s.nodes))
	for _, node := range s.nodes {
		host, port, err := net.SplitHostPort(node)
		if err != nil {
			continue
		}
		if s.opts.HAProxyHost != "" {
			host = s.opts.HAProxyHost
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		parts = append(parts, "tcp:"+net.JoinHostPort(host, port))
	}
	return strings.Join(parts, ",")
}

func (s *Sim) Manifest() map[string]Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]Entry, len(s.units))
	for name, made := range s.units {
		entry := made.entry
		entry.Settings = make(map[string]string, len(made.entry.Settings))
		for key, value := range made.entry.Settings {
			entry.Settings[key] = value
		}
		if name == "haproxy" {
			entry.Endpoint = s.nodeEndpoint()
		}
		out[name] = entry
	}
	return out
}

func (s *Sim) WriteEndpoints(path string) error {
	endpoints := map[string]string{}
	for name, entry := range s.Manifest() {
		if len(entry.Template) == 0 {
			endpoints[name] = entry.Endpoint
			continue
		}
		endpoints["sim_"+name] = entry.Endpoint
		for variant, item := range entry.Variants {
			endpoints["sim_"+name+"_"+variant] = item.Endpoint
		}
	}
	data, err := json.MarshalIndent(endpoints, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func (s *Sim) Vault() map[string][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]byte, len(s.secrets))
	for name, value := range s.secrets {
		out[name] = append([]byte(nil), value...)
	}
	return out
}

func (s *Sim) WriteVault(dir string, uid, gid int) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return errors.New("vault directory must be an absolute path")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	root := os.Geteuid() == 0
	for name, value := range s.Vault() {
		path := filepath.Join(dir, name)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.WriteFile(path, value, 0o400); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o400); err != nil {
			return err
		}
		if root {
			if err := os.Chown(path, uid, gid); err != nil {
				return err
			}
		}
	}
	if root {
		if err := os.Chown(dir, uid, gid); err != nil {
			return err
		}
	}
	return os.Chmod(dir, 0o500)
}

func (s *Sim) Listen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listening {
		return nil
	}
	nodes, err := s.units["haproxy"].listen(s.nodes)
	if err != nil {
		return err
	}
	s.nodes, s.listening = nodes, true
	return nil
}

func (s *Sim) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, made := range s.units {
		if made.close != nil {
			made.close()
		}
	}
	s.listening = false
}

func (s *Sim) replace(provider string, keep bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.units[provider]
	if !ok {
		return ErrUnknown
	}
	var members []Member
	binding := s.binding()
	if keep {
		if old.load == nil {
			return ErrUnsupported
		}
		members, binding = old.members(), old.bound
	}
	if old.close != nil {
		old.close()
	}
	made, err := s.build[provider](binding)
	if err != nil {
		return err
	}
	made.entry.Provider, made.bound = provider, binding
	made.seeded = map[string]bool{}
	if keep {
		made.load(members)
		for key := range old.seeded {
			made.seeded[key] = true
		}
	}
	if made.listen != nil && s.listening {
		if _, err := made.listen(s.nodes); err != nil {
			return err
		}
	}
	s.units[provider] = made
	return nil
}

func (s *Sim) Reset(provider string) error {
	return s.replace(provider, false)
}

func (s *Sim) State(provider string) (State, error) {
	made, ok := s.unit(provider)
	if !ok {
		return State{}, ErrUnknown
	}
	state := State{Members: []Member{}}
	made.mu.Lock()
	seeded := make(map[string]bool, len(made.seeded))
	for key := range made.seeded {
		seeded[key] = true
	}
	made.mu.Unlock()
	for _, member := range made.members() {
		member.Address = address(member.Address)
		switch {
		case seeded[member.Address]:
			member.Owner = string(waf.OwnerForeign)
		case member.Marker != "" && member.Owner == "":
			member.Owner = string(waf.OwnerForeign)
			if strings.HasPrefix(member.Marker, s.opts.Owner) {
				member.Owner = string(waf.OwnerOurs)
			}
		case member.Owner == "":
			member.Owner = string(waf.OwnerUnknown)
		}
		state.Members = append(state.Members, member)
	}
	sort.SliceStable(state.Members, func(i, j int) bool { return state.Members[i].Address < state.Members[j].Address })
	state.Writes, state.Calls = made.counts()
	if made.version != nil {
		version := made.version()
		state.FeedVersion = &version
	}
	return state, nil
}

func (s *Sim) Seed(provider, text string) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.seed == nil {
		return ErrUnsupported
	}
	prefix, ok := parse(text)
	if !ok {
		return ErrInput
	}
	if err := made.seed(prefix); err != nil {
		return err
	}
	made.mu.Lock()
	made.seeded[canonical(prefix)] = true
	made.mu.Unlock()
	return nil
}

func (s *Sim) Fail(provider string, status int, retryAfter string, count int) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.fail == nil {
		return ErrUnsupported
	}
	if status < 400 || status > 599 || count < 0 || count > 1000 || strings.ContainsAny(retryAfter, "\r\n") {
		return ErrInput
	}
	if count == 0 {
		count = 1
	}
	if err := made.fail(status, retryAfter); err != nil {
		return err
	}
	made.mu.Lock()
	made.failLeft, made.failStatus, made.failRetry = count-1, status, retryAfter
	made.mu.Unlock()
	return nil
}

func (u *unit) served(status int) {
	u.mu.Lock()
	again := u.failLeft > 0 && status == u.failStatus
	if again {
		u.failLeft--
	}
	code, retry := u.failStatus, u.failRetry
	u.mu.Unlock()
	if again {
		u.fail(code, retry)
	}
}

func (s *Sim) Drop(provider string) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.drop == nil {
		return ErrUnsupported
	}
	return made.drop()
}

func (s *Sim) Delay(provider string, delay Delay) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.delay == nil {
		return ErrUnsupported
	}
	if delay.Polls < 0 || delay.Seconds < 0 || delay.Polls > 1000000 || delay.Seconds > 86400 || (delay.Hold && delay.Release) {
		return ErrInput
	}
	return made.delay(delay)
}

func (s *Sim) Revoke(provider string) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.revoke == nil {
		return ErrUnsupported
	}
	return made.revoke()
}

func (s *Sim) Restore(provider string) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.restore != nil {
		return made.restore()
	}
	if made.revoke == nil {
		return ErrUnsupported
	}
	return s.replace(provider, true)
}

func (s *Sim) Scope(provider string, binding Binding) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.scope == nil {
		return ErrUnsupported
	}
	if (waf.Scope{Environment: s.opts.Environment, Host: binding.Host, Method: binding.Method, Path: binding.Path}).Validate() != nil || strings.ContainsAny(binding.Host+binding.Path, `'"\{}`) {
		return ErrInput
	}
	if err := made.scope(binding); err != nil {
		return err
	}
	made.mu.Lock()
	made.bound = binding
	made.mu.Unlock()
	return nil
}

func (s *Sim) Restart(provider string) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.restart == nil {
		return ErrUnsupported
	}
	return made.restart()
}

func (s *Sim) Refresh(ctx context.Context, provider string) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.refresh == nil {
		return ErrUnsupported
	}
	return made.refresh(ctx)
}

func (s *Sim) Offline(provider string, offline bool) error {
	made, ok := s.unit(provider)
	if !ok {
		return ErrUnknown
	}
	if made.offline == nil {
		return ErrUnsupported
	}
	return made.offline(offline)
}
