package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/httpx"
	"wafcore/internal/imagecheck"
	"wafcore/internal/offence"
	"wafcore/internal/quarantine"
)

const (
	uploadStatusPrefix = "/.well-known/waf/uploads/"
	uploadRetryAfter   = 2
	uploadDrain        = 17<<20 + 64<<10
)

const (
	uploadClean = iota
	uploadRefused
	uploadFailed
	uploadQueued
	uploadForwarded
	uploadRejected
	uploadExpired
	uploadResults
)

var uploadLabels = [uploadResults]string{"clean", "refused", "failed", "queued", "forwarded", "rejected", "expired"}

type Sanitizer interface {
	Sanitize(ctx context.Context, filename, declaredType string, data []byte, limits imagecheck.Limits) (imagecheck.Result, error)
}

type Uploads struct {
	Sanitizer Sanitizer
	Store     *quarantine.Store
	Workers   int
	Backlog   int
}

type pending struct {
	id       string
	request  engine.Request
	header   http.Header
	uri      string
	host     string
	remote   string
	trusted  bool
	address  string
	proto    string
	session  string
	verified string
	path     string
}

type uploadCounters [uploadResults]atomic.Uint64

type discard struct {
	header http.Header
	status int
}

func (d *discard) Header() http.Header         { return d.header }
func (d *discard) Write(p []byte) (int, error) { return len(p), nil }
func (d *discard) WriteHeader(status int) {
	if d.status == 0 {
		d.status = status
	}
}

func (g *Gateway) sanitize(ctx context.Context, snap *engine.Snapshot, d engine.Decision) (engine.Decision, []imagecheck.Result, error) {
	clean := make([]imagecheck.Result, len(d.Upload.Files))
	for index, part := range d.Upload.Files {
		spec, found := snap.FileLimits(d.RouteID, part.Field)
		if !found {
			return snap.FileRefused(d, index, imagecheck.CodeFileProcessingFailed, imagecheck.ClassValidation), nil, nil
		}
		limits := imagecheck.Limits{MaxBytes: int64(spec.MaxBytes), MaxPixels: spec.MaxPixels, MaxWidth: spec.MaxWidth, MaxHeight: spec.MaxHeight, Types: spec.Types}
		result, err := g.uploads.Sanitizer.Sanitize(ctx, part.Filename, part.Type, part.Data, limits)
		var problem *imagecheck.Problem
		switch {
		case errors.As(err, &problem):
			return snap.FileRefused(d, index, problem.Code, problem.Class), nil, nil
		case err != nil:
			return d, nil, err
		}
		clean[index] = result
	}
	return d, clean, nil
}

func encode(d engine.Decision, clean []imagecheck.Result) (string, []byte) {
	return d.Upload.Encode(func(index int, part engine.FilePart) engine.FilePart {
		part.Type, part.Data, part.Filename = clean[index].Type, clean[index].Data, ""
		return part
	})
}

func (g *Gateway) owners(v *visit, verified string) []string {
	out := make([]string, 0, 2)
	if v != nil && v.valid && !v.minted {
		out = append(out, "session:"+v.ref)
	}
	if verified != "" {
		out = append(out, "address:"+verified)
	}
	return out
}

func (g *Gateway) hold(ctx context.Context, snap *engine.Snapshot, d engine.Decision, req *engine.Request, r *http.Request, ex *exchange, verified, path string) (string, bool) {
	if g.uploads == nil || g.uploads.Store == nil || g.jobs == nil || d.Mode != engine.ModeEnforce {
		return "", false
	}
	options, async := snap.UploadOptions(d.RouteID)
	if !async || len(req.Body) < options.AsyncOverBytes {
		return "", false
	}
	owners := g.owners(ex.visit, verified)
	if len(owners) == 0 {
		return "", false
	}
	job, err := g.uploads.Store.Put(ctx, owners[0], d.RouteID, req.Body, time.Duration(options.JobTTLSeconds)*time.Second)
	if err != nil {
		return "", false
	}
	item := &pending{id: job.ID, request: *req, header: r.Header.Clone(), uri: r.RequestURI, host: r.Host, remote: r.RemoteAddr, trusted: ex.trusted, address: ex.address, proto: ex.proto, verified: verified, path: path}
	item.request.Body, item.request.Header = nil, item.header
	if ex.visit != nil {
		item.session = ex.visit.ref
	}
	select {
	case g.jobs <- item:
		g.metrics.uploads[uploadQueued].Add(1)
		return job.ID, true
	default:
		g.uploads.Store.Finish(ctx, job.ID, quarantine.StateFailed, "QUEUE_FULL", 0)
		return "", false
	}
}

func writeAccepted(w http.ResponseWriter, jobID, requestID string) {
	location := uploadStatusPrefix + jobID
	header := w.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Location", location)
	header.Set("Retry-After", strconv.Itoa(uploadRetryAfter))
	body := `{"job_id":"` + jobID + `","state":"queued","status_url":"` + location + `","request_id":"` + requestID + `"}` + "\n"
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusAccepted)
	io.WriteString(w, body)
}

func (g *Gateway) jobStatus(w http.ResponseWriter, r *http.Request, id, requestID string, owners []string) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		header.Set("Allow", "GET, HEAD")
		httpx.ClientProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "", "", requestID)
		return
	}
	if g.uploads != nil && g.uploads.Store != nil && !strings.Contains(id, "/") {
		for _, owner := range owners {
			job, found, err := g.uploads.Store.Get(r.Context(), id, owner)
			if err != nil {
				httpx.WriteUnavailable(w, uploadRetryAfter, requestID)
				return
			}
			if !found {
				continue
			}
			body := make([]byte, 0, 200)
			body = append(body, `{"job_id":`...)
			body = strconv.AppendQuote(body, job.ID)
			body = append(body, `,"state":`...)
			body = strconv.AppendQuote(body, job.State)
			if job.Reason != "" {
				body = append(body, `,"reason":`...)
				body = strconv.AppendQuote(body, job.Reason)
			}
			if job.OriginStatus != 0 {
				body = append(body, `,"origin_status":`...)
				body = strconv.AppendInt(body, int64(job.OriginStatus), 10)
			}
			body = append(body, `,"expires_at":`...)
			body = strconv.AppendQuote(body, job.ExpiresAt.UTC().Format(time.RFC3339))
			body = append(body, '}', '\n')
			header.Set("Content-Type", "application/json; charset=utf-8")
			header.Set("X-Content-Type-Options", "nosniff")
			header.Set("Content-Length", strconv.Itoa(len(body)))
			if job.State == quarantine.StateQueued || job.State == quarantine.StateProcessing {
				header.Set("Retry-After", strconv.Itoa(uploadRetryAfter))
			}
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				w.Write(body)
			}
			return
		}
	}
	httpx.ClientProblem(w, http.StatusNotFound, "not_found", "", "", requestID)
}

func (g *Gateway) finish(ctx context.Context, item *pending, state, reason string, status int, result int) {
	if err := g.uploads.Store.Finish(ctx, item.id, state, reason, status); err == nil {
		g.metrics.uploads[result].Add(1)
	}
}

func (g *Gateway) process(ctx context.Context, item *pending) {
	store := g.uploads.Store
	data, job, err := store.Take(ctx, item.id)
	if err != nil {
		return
	}
	snap := g.snapshot.Load()
	if snap == nil {
		g.finish(ctx, item, quarantine.StateFailed, "POLICY_UNAVAILABLE", 0, uploadFailed)
		return
	}
	req := item.request
	req.Body, req.BodyState, req.HasBody = data, engine.BodyComplete, true
	d := snap.Decide(&req)
	if d.Action != engine.ActionAllow || d.Upload == nil || d.RouteID != job.Route {
		reason := d.ReasonCode
		if d.Action == engine.ActionAllow {
			reason = "ROUTE_CHANGED"
		}
		g.finish(ctx, item, quarantine.StateRejected, reason, 0, uploadRejected)
		return
	}
	limit, cancel := context.WithTimeout(ctx, job.ExpiresAt.Sub(g.now()))
	defer cancel()
	refused, clean, err := g.sanitize(limit, snap, d)
	switch {
	case err != nil:
		g.finish(ctx, item, quarantine.StateFailed, imagecheck.CodeFileProcessingFailed, 0, uploadFailed)
		return
	case refused.WouldAction != engine.ActionAllow:
		g.finish(ctx, item, quarantine.StateRejected, refused.ReasonCode, 0, uploadRejected)
		if g.enforcer != nil && refused.Origin == engine.OriginSecurity {
			g.enforcer.Report(ctx, offence.Event{
				EventID: "evt_" + strings.TrimPrefix(refused.DecisionID, "dec_"), RequestID: req.ID, DecisionID: refused.DecisionID, At: g.now(), Host: req.Host, Method: req.Method, Route: item.path, Family: refused.Family, Severity: refused.Severity,
				Session: item.session, IP: item.verified, IPVerified: item.verified != "", Mode: refused.Mode, Origin: refused.Origin, Action: refused.Action, Applied: "block",
			})
		}
		return
	}
	contentType, body := encode(d, clean)
	out, err := http.NewRequestWithContext(limit, req.Method, "https://"+item.host+item.uri, bytes.NewReader(body))
	if err != nil {
		g.finish(ctx, item, quarantine.StateFailed, "ORIGIN_REQUEST_INVALID", 0, uploadFailed)
		return
	}
	out.Header = item.header.Clone()
	out.Header.Set("Content-Type", contentType)
	out.Header.Del("Content-Length")
	out.Host, out.RemoteAddr, out.RequestURI = item.host, item.remote, item.uri
	out.ContentLength = int64(len(body))
	ex := &exchange{id: req.ID, started: time.Now(), trusted: item.trusted, address: item.address, proto: item.proto, host: item.host, at: g.now(), snap: snap, route: d.RouteID}
	writer := &discard{header: http.Header{}}
	g.proxy.ServeHTTP(writer, out.WithContext(context.WithValue(out.Context(), exchangeKey{}, ex)))
	if g.usage != nil {
		g.usage.Deferred(d.RouteID)
	}
	switch {
	case ex.failed:
		g.finish(ctx, item, quarantine.StateFailed, "ORIGIN_UNREACHABLE", 0, uploadFailed)
	case ex.held:
		g.finish(ctx, item, quarantine.StateForwarded, "RESPONSE_WITHHELD", http.StatusBadGateway, uploadForwarded)
	default:
		g.finish(ctx, item, quarantine.StateForwarded, "", writer.status, uploadForwarded)
	}
}

func (g *Gateway) Sweep(ctx context.Context) {
	if g.uploads == nil || g.uploads.Store == nil {
		return
	}
	if removed := g.uploads.Store.Sweep(ctx); removed > 0 {
		g.metrics.uploads[uploadExpired].Add(uint64(removed))
	}
}

func (g *Gateway) Run(ctx context.Context) {
	defer g.streams.stop()
	if g.uploads == nil || g.uploads.Store == nil || g.jobs == nil {
		<-ctx.Done()
		return
	}
	workers := g.uploads.Workers
	if workers <= 0 {
		workers = 2
	}
	for range workers {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case item := <-g.jobs:
					g.process(ctx, item)
				}
			}
		}()
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.Sweep(ctx)
		}
	}
}
