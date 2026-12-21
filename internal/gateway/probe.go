package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"wafcore/internal/engine"
)

const (
	ProbeNotRun         = "not_run"
	ProbeForwardRefused = "forward_refused"
	ProbeNotForwarded   = "not_forwarded"
	ProbeOriginFailed   = "origin_failed"
	ProbeTimeout        = "timeout"
	ProbeWithheld       = "response_withheld"
	ProbeUnavailable    = "unavailable"
	ProbeNotDecided     = "not_decided"
	ProbeModelNotAsked  = "not_asked"

	probeRecords = 1024
)

type ProbeItem struct {
	N           int
	Method      string
	Path        string
	Query       string
	ContentType string
	Body        string
	Forward     bool
}

type ProbeOutcome struct {
	N            int
	Status       int
	Action       string
	WouldAction  string
	Origin       string
	Reason       string
	Route        string
	Mode         string
	Forwarded    bool
	OriginStatus int
	MS           float64
	Error        string
	Model        *ProbeModel
}

type ProbeModel struct {
	State      string
	Score      float64
	Field      string
	WouldBlock bool
	Blocked    bool
}

type Prober struct {
	live *Gateway
	twin *Gateway
}

type probeForwardKey struct{}

type probeWriter struct {
	header http.Header
	status int
}

func (w *probeWriter) Header() http.Header {
	return w.header
}

func (w *probeWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *probeWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return len(data), nil
}

func probeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

func probeForwards(r *http.Request, flow string) bool {
	forward, _ := r.Context().Value(probeForwardKey{}).(bool)
	return forward && flow == "" && probeMethod(r.Method)
}

func NewProber(live *Gateway, opts Options) (*Prober, error) {
	if live == nil {
		return nil, errors.New("a prober needs the running gateway")
	}
	dry := Options{Target: opts.Target, Transport: opts.Transport, RecordCapacity: probeRecords, Now: opts.Now, Streams: opts.Streams}
	if opts.Uploads != nil && opts.Uploads.Sanitizer != nil {
		dry.Uploads = &Uploads{Sanitizer: opts.Uploads.Sanitizer}
	}
	twin, err := New(dry)
	if err != nil {
		return nil, err
	}
	twin.dry = true
	if live.judge != nil {
		cfg := live.judge.cfg
		cfg.Scope, cfg.Log = ModelScopeAll, nil
		if twin.judge, err = newJudge(cfg); err != nil {
			return nil, err
		}
	}
	return &Prober{live: live, twin: twin}, nil
}

func (p *Prober) Policy() (string, bool) {
	snap := p.live.snapshot.Load()
	if snap == nil {
		return "", false
	}
	return snap.Version(), true
}

func (p *Prober) ModelDecision() bool {
	return p.live.judge != nil
}

func (p *Prober) Probe(ctx context.Context, item ProbeItem, forwarding bool) ProbeOutcome {
	out := ProbeOutcome{N: item.N}
	snap := p.live.snapshot.Load()
	if snap == nil {
		out.Error = ProbeUnavailable
		return out
	}
	hosts := snap.Hosts()
	target := item.Path
	if item.Query != "" {
		target += "?" + item.Query
	}
	if len(hosts) == 0 || !strings.HasPrefix(item.Path, "/") || item.Method == "" {
		out.Error = ProbeNotDecided
		return out
	}
	address, err := url.Parse("http://" + hosts[0] + target)
	if err != nil {
		address, forwarding = &url.URL{Path: "/"}, false
	}
	address.Scheme, address.Host = "", ""
	p.twin.snapshot.Store(snap)
	forward := item.Forward && forwarding && probeMethod(item.Method)
	req := &http.Request{
		Method: item.Method, URL: address, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{},
		Body: http.NoBody, Host: hosts[0], RequestURI: target, TLS: &tls.ConnectionState{},
	}
	if item.ContentType != "" {
		req.Header.Set("Content-Type", item.ContentType)
	}
	if item.Body != "" {
		req.Body, req.ContentLength = io.NopCloser(strings.NewReader(item.Body)), int64(len(item.Body))
	}
	answer := &probeWriter{header: http.Header{}}
	p.twin.serve(answer, req.WithContext(context.WithValue(ctx, probeForwardKey{}, forward)), false)
	stored, found := p.twin.records.get(answer.header.Get("X-Request-Id"))
	if !found {
		out.Status, out.Error = answer.status, ProbeNotDecided
		return out
	}
	out.Status, out.Action, out.WouldAction, out.Origin, out.Reason = stored.HTTPStatus, stored.Action, stored.WouldAction, stored.Origin, stored.ReasonCode
	out.Mode, out.MS = stored.Mode, float64(stored.EngineNS)/1e6
	if stored.RouteID != engine.RouteUnmatched {
		out.Route = stored.RouteID
	}
	if p.twin.judge != nil {
		out.Model = &ProbeModel{State: ProbeModelNotAsked}
		if judged := stored.ModelDecision; judged != nil {
			*out.Model = ProbeModel{State: judged.State, Score: judged.Score, Field: judged.Field, WouldBlock: judged.WouldBlock, Blocked: judged.Blocked}
		}
	}
	switch {
	case stored.Applied == "unavailable":
		out.Error = ProbeUnavailable
	case stored.Applied == "failed":
		out.Forwarded, out.Error = true, ProbeOriginFailed
		if stored.HTTPStatus == http.StatusGatewayTimeout {
			out.Error = ProbeTimeout
		}
	case stored.Applied == "allow" && stored.HTTPStatus != 0:
		out.Forwarded = true
		if stored.ResponseAction == "hold" {
			out.Error = ProbeWithheld
		} else {
			out.OriginStatus = stored.HTTPStatus
		}
	case stored.Applied == "allow" && item.Forward && !probeMethod(item.Method):
		out.Error = ProbeForwardRefused
	case stored.Applied == "allow" && item.Forward:
		out.Error = ProbeNotForwarded
	}
	return out
}
