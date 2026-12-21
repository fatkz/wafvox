package runner

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"wafcore/cmd/loadgen/gen"
	"wafcore/internal/tlsx"
	"wafcore/tools/perf/measure"
	"wafcore/tools/perf/profile"
	"wafcore/tools/perf/quality"
	"wafcore/tools/perf/result"
)

const (
	QualityOff    = "off"
	networkNote   = "isolated compose networks of one host (edge, mesh, origin); generator, entries, agents and shop share the machine"
	stepPause     = time.Second
	qualityWorker = 8
	qualityRate   = 200
)

var WorkerNames = []string{"worker", "labworker", "labworker2"}

type QualityConfig struct {
	Mode      string
	Split     string
	Templates string
	Entry     string
}

type Config struct {
	Profiles  []profile.Profile
	Selection profile.Selection
	Quality   QualityConfig
	Getenv    func(string) string
	Resolve   Resolver
	Log       io.Writer
	RunID     string
}

func httpClient(cfg *tls.Config, connections int) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     cfg,
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConns:        connections,
			MaxIdleConnsPerHost: connections,
			IdleConnTimeout:     30 * time.Second,
			ForceAttemptHTTP2:   false,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func list(value string) []string {
	var out []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

type run struct {
	cfg     Config
	secrets string
	host    string
	guard   Guard
	admin   *http.Client
	admins  []string
	hooks   *http.Client
	hookURL string
	workers []string
	env     result.Environment
}

func (s *run) logf(format string, args ...any) {
	if s.cfg.Log != nil {
		fmt.Fprintf(s.cfg.Log, format+"\n", args...)
	}
}

func (s *run) require(key string) (string, error) {
	value := s.cfg.Getenv(key)
	if value == "" {
		return "", errors.New("environment variable is not defined: " + key)
	}
	return value, nil
}

func (s *run) target(t profile.Target, connections int) (gen.Target, error) {
	base, err := s.require(t.URLEnv)
	if err != nil {
		return gen.Target{}, err
	}
	base = strings.TrimSuffix(base, "/")
	if err := s.guard.Check(base); err != nil {
		return gen.Target{}, err
	}
	name := t.ServerName
	if name == "host" {
		name = s.host
	}
	cfg, err := tlsx.Client(s.secrets, name, t.Identity)
	if err != nil {
		return gen.Target{}, err
	}
	out := gen.Target{Name: t.Service, BaseURL: base, Client: httpClient(cfg, connections)}
	if t.HostHeader {
		out.Host = s.host
	}
	return out, nil
}

func (s *run) open() error {
	var err error
	if s.secrets, err = s.require("SECRETS_DIR"); err != nil {
		return err
	}
	if s.host, err = s.require("GATEWAY_HOST"); err != nil {
		return err
	}
	s.guard = Guard{Names: DemoNames, Resolve: s.cfg.Resolve}
	s.admins = list(s.cfg.Getenv("AGENT_ADMIN_URLS"))
	if len(s.admins) == 0 {
		s.admins = list(s.cfg.Getenv("AGENT_ADMIN_URL"))
	}
	if len(s.admins) == 0 {
		return errors.New("environment variable is not defined: AGENT_ADMIN_URLS")
	}
	if s.hookURL, err = s.require("SHOP_HOOKS_URL"); err != nil {
		return err
	}
	s.workers = list(s.cfg.Getenv("PERF_WORKER_ADMIN_URLS"))
	workerGuard := Guard{Names: WorkerNames, Resolve: s.cfg.Resolve}
	addresses := append(append([]string{}, s.admins...), s.hookURL)
	for _, item := range s.cfg.Profiles {
		if value := strings.TrimSuffix(s.cfg.Getenv(item.Target.URLEnv), "/"); value != "" && !slices.Contains(addresses, value) {
			addresses = append(addresses, value)
		}
	}
	for _, address := range addresses {
		if _, err := s.guard.Form(address); err != nil {
			return err
		}
	}
	for _, address := range s.workers {
		if _, err := workerGuard.Form(address); err != nil {
			return err
		}
	}
	for _, address := range addresses {
		if err := s.guard.Check(address); err != nil {
			return err
		}
	}
	for _, address := range s.workers {
		if err := workerGuard.Check(address); err != nil {
			return err
		}
	}
	adminTLS, err := tlsx.Client(s.secrets, "agent", true)
	if err != nil {
		return err
	}
	hooksTLS, err := tlsx.Client(s.secrets, "shop", true)
	if err != nil {
		return err
	}
	s.admin, s.hooks = httpClient(adminTLS, 4), httpClient(hooksTLS, 4)
	return nil
}

func (s *run) stack(p profile.Profile, target gen.Target) Stack {
	out := Stack{Target: target, Hooks: s.hooks, HooksURL: s.hookURL}
	if p.Path == profile.PathInline || p.Path == profile.PathFull {
		out.Admin, out.AdminURLs = s.admin, s.admins
	}
	return out
}

func (s *run) measure(ctx context.Context, p profile.Profile) (*result.ProfileResult, error) {
	res := &result.ProfileResult{Schema: result.Schema, Profile: p, Digest: p.Digest(), State: result.StateMeasured}
	target, err := s.target(p.Target, p.MaxInFlight)
	if err != nil {
		return nil, err
	}
	stack := s.stack(p, target)
	safe := 0
	for _, rate := range p.Rates {
		entry := result.RateResult{Rate: rate}
		for repetition := 1; repetition <= p.Repetitions; repetition++ {
			s.logf("%s: %d requests per second, repetition %d of %d", p.ID, rate, repetition, p.Repetitions)
			step, err := RunStep(ctx, stack, p, rate, repetition, s.env)
			if err != nil {
				return nil, err
			}
			entry.Steps = append(entry.Steps, step)
			load := step.Load
			s.logf("  started %.1f, completed %.1f per second, dropped %d, errors %d, unexpected %d, p99 %.3f ms", load.StartedRPS, load.CompletedRPS, load.Dropped, load.Errors, load.UnexpectedStatus, load.Latency.P99MS)
			if load.Aborted || load.Saturated {
				reason := load.AbortReason
				if reason == "" {
					reason = "generator saturated: " + strings.Join(load.SaturationReasons, "; ")
				}
				last := "none"
				if safe > 0 {
					last = fmt.Sprintf("%d requests per second", safe)
				}
				entry.Stopped = fmt.Sprintf("stopped at %d requests per second after repetition %d: %s; last rate without this problem: %s", rate, repetition, reason, last)
				s.logf("  %s", entry.Stopped)
				res.Rates = append(res.Rates, entry)
				return res, nil
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(stepPause):
			}
		}
		res.Rates = append(res.Rates, entry)
		safe = rate
	}
	return res, nil
}

func refused(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity, http.StatusTooManyRequests:
		return true
	}
	return false
}

func httpDecider(ctx context.Context, target gen.Target, pace <-chan time.Time) quality.Decider {
	return func(sample quality.Sample) (quality.Outcome, error) {
		select {
		case <-pace:
		case <-ctx.Done():
			return quality.Outcome{}, ctx.Err()
		}
		var body io.Reader
		if sample.Body != "" {
			body = strings.NewReader(sample.Body)
		}
		req, err := http.NewRequestWithContext(ctx, sample.Method, target.BaseURL+sample.Path, body)
		if err != nil {
			return quality.Outcome{}, err
		}
		if target.Host != "" {
			req.Host = target.Host
		}
		req.Header.Set("User-Agent", "wafvox-quality")
		req.Header.Set("Accept", "application/json")
		if sample.ContentType != "" {
			req.Header.Set("Content-Type", sample.ContentType)
		}
		resp, err := target.Client.Do(req)
		if err != nil {
			return quality.Outcome{}, err
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		out := quality.Outcome{Status: resp.StatusCode, Refused: refused(resp.StatusCode), Reason: "status " + resp.Status}
		switch {
		case resp.StatusCode == http.StatusForbidden:
			out.Origin = quality.GroupSecurity
		case out.Refused:
			out.Origin = quality.GroupValidation
		}
		return out, nil
	}
}

func (s *run) sampled(ctx context.Context) (float64, bool) {
	total := 0.0
	for _, base := range s.admins {
		text, err := fetch(ctx, s.admin, base+"/metrics")
		if err != nil {
			return 0, false
		}
		value, ok := measure.Gauge(text, `waf_review_samples_total{result="sent"}`)
		if !ok {
			return 0, false
		}
		total += value
	}
	return total, true
}

func (s *run) quality(ctx context.Context) (*quality.Report, error) {
	q := s.cfg.Quality
	templates, err := quality.Load(q.Templates)
	if err != nil {
		return nil, err
	}
	samples, err := templates.Generate(q.Split)
	if err != nil {
		return nil, err
	}
	started := time.Now().UTC()
	var report quality.Report
	if q.Mode == quality.ModeEngine {
		decide, version, done, err := quality.EngineDecider()
		if err != nil {
			return nil, err
		}
		defer done()
		if report, err = quality.Evaluate(samples, decide, qualityWorker); err != nil {
			return nil, err
		}
		report.PolicyVersion = version
	} else {
		var entry *profile.Profile
		for _, p := range s.cfg.Profiles {
			if p.Entry == q.Entry && p.Path == profile.PathInline && p.Stack.Runnable {
				entry = &p
				break
			}
		}
		if entry == nil {
			return nil, fmt.Errorf("quality: no runnable agent profile describes the entry %q", q.Entry)
		}
		target, err := s.target(entry.Target, qualityWorker)
		if err != nil {
			return nil, err
		}
		var violations, legitimate []quality.Sample
		for _, sample := range samples {
			if sample.Label == quality.LabelViolation {
				violations = append(violations, sample)
			} else {
				legitimate = append(legitimate, sample)
			}
		}
		stack := Stack{Hooks: s.hooks, HooksURL: s.hookURL}
		ticker := time.NewTicker(time.Second / qualityRate)
		defer ticker.Stop()
		sentBefore, sentKnown := s.sampled(ctx)
		originBefore, originErr := originCount(ctx, stack)
		s.logf("quality: %d labelled violations through %s", len(violations), q.Entry)
		if _, err := quality.Evaluate(violations, httpDecider(ctx, target, ticker.C), qualityWorker); err != nil {
			return nil, err
		}
		originAfter, afterErr := originCount(ctx, stack)
		s.logf("quality: %d legitimate samples and %d violations through %s", len(legitimate), len(violations), q.Entry)
		if report, err = quality.Evaluate(samples, httpDecider(ctx, target, ticker.C), qualityWorker); err != nil {
			return nil, err
		}
		report.Entry = q.Entry
		if scrapes, err := scrapeAll(ctx, Stack{Admin: s.admin, AdminURLs: s.admins}); err == nil && len(scrapes) > 0 {
			report.PolicyVersion = scrapes[0].PolicyVersion
		}
		if originErr == nil && afterErr == nil {
			report.RefusalsReachingOrigin = quality.Measure{State: result.StateMeasured, Value: float64(originAfter - originBefore), Reason: "origin counter delta of a pass that sent only the labelled violations"}
		}
		if sentAfter, ok := s.sampled(ctx); ok && sentKnown {
			report.SentToModel = quality.Measure{State: result.StateMeasured, Value: sentAfter - sentBefore, Reason: "delta of waf_review_samples_total{result=\"sent\"} over all agents during the run"}
		}
	}
	report.Mode, report.Seed = q.Mode, templates.Seed
	report.StartedAt, report.FinishedAt = started.Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)
	return &report, nil
}

func (s *run) resetOrigin(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.hookURL+"/__test/reset", nil)
	if err != nil {
		return err
	}
	resp, err := s.hooks.Do(req)
	if err != nil {
		return fmt.Errorf("the shop test state could not be reset: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("the shop test state could not be reset: status %d", resp.StatusCode)
	}
	return nil
}

func encode(value any) (string, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	return string(data) + "\n", err
}

func Execute(ctx context.Context, cfg Config) (result.Bundle, error) {
	plan, err := profile.Plan(cfg.Profiles, cfg.Selection)
	if err != nil {
		return result.Bundle{}, err
	}
	s := &run{cfg: cfg}
	if err := s.open(); err != nil {
		return result.Bundle{}, err
	}
	state, _ := Probe(ctx, Stack{Admin: s.admin, AdminURLs: s.admins}, s.workers)
	s.env = Host()
	s.env.Network, s.env.External = networkNote, state.Describe()
	for _, item := range plan {
		if item.State == profile.StateRun {
			if err := AllowStart(item.Profile, state, cfg.Selection.AllowHighVolume); err != nil {
				return result.Bundle{}, err
			}
		}
	}
	if err := s.resetOrigin(ctx); err != nil {
		return result.Bundle{}, err
	}
	defer func() {
		if err := s.resetOrigin(context.WithoutCancel(ctx)); err != nil {
			s.logf("%v", err)
		}
	}()
	bundle := result.Bundle{Directory: cfg.RunID, Files: map[string]string{}}
	manifest := result.Manifest{Schema: result.Schema, RunID: cfg.RunID, Suite: "short", StartedAt: time.Now().UTC().Format(time.RFC3339), SourceVersion: s.env.SourceVersion}
	for _, item := range plan {
		p := item.Profile
		entry := result.Entry{ID: p.ID, State: result.StateNotRun, Reason: item.Reason}
		if item.State == profile.StateRun && manifest.Stopped == "" {
			res, err := s.measure(ctx, p)
			if err != nil {
				res = &result.ProfileResult{Schema: result.Schema, Profile: p, Digest: p.Digest(), State: result.StateNotRun, Reason: "the profile could not be measured: " + err.Error()}
				s.logf("%s: %s", p.ID, res.Reason)
			}
			entry.File, entry.State, entry.Reason = p.ID+".json", res.State, res.Reason
			if bundle.Files[entry.File], err = encode(res); err != nil {
				return result.Bundle{}, err
			}
			if ctx.Err() != nil {
				manifest.Stopped = "the run was interrupted during " + p.ID
			}
		} else if item.State == profile.StateRun {
			entry.Reason = manifest.Stopped
		}
		manifest.Profiles = append(manifest.Profiles, entry)
	}
	if cfg.Quality.Mode != QualityOff && manifest.Stopped == "" {
		report, err := s.quality(ctx)
		if err != nil {
			s.logf("quality: %v", err)
		} else {
			manifest.Quality = result.QualityName
			if bundle.Files[result.QualityName], err = encode(report); err != nil {
				return result.Bundle{}, err
			}
		}
	}
	manifest.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	if bundle.Files[result.ManifestName], err = encode(manifest); err != nil {
		return result.Bundle{}, err
	}
	return bundle, nil
}

func Summarize(bundle result.Bundle, opts result.Options) (string, error) {
	root, err := os.MkdirTemp("", "perf-summary-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(root)
	dir, err := bundle.Write(root)
	if err != nil {
		return "", err
	}
	return result.Summary(dir, opts)
}
