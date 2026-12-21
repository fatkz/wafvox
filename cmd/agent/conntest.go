package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"wafcore/internal/agentcmd/probe"
	"wafcore/internal/agentlink"
	"wafcore/internal/gateway"
	"wafcore/internal/ids"
	"wafcore/internal/tlsx"
)

const (
	identityTTL     = 5 * time.Second
	arrivalAttempts = 3
	trafficInterval = time.Minute
)

type connection struct {
	link    agentlink.Link
	linked  bool
	out     io.Writer
	epoch   string
	traffic *probe.Traffic
	probes  *probe.Receiver
	sender  *probe.Sender
	admin   http.Handler

	mu     sync.Mutex
	cached *agentlink.Identity
	loaded time.Time
}

type recorded struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (r *recorded) Header() http.Header {
	return r.header
}

func (r *recorded) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *recorded) Write(data []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(data)
}

func entryRoots() (*x509.CertPool, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	for _, path := range []string{filepath.Join(secrets(), "gateway", "ca.crt"), filepath.Join(secrets(), "entry", "ca.crt")} {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("entry root certificate could not be read: " + path)
		}
	}
	return roots, nil
}

func connecting(out io.Writer, link agentlink.Link, linked bool, key ed25519.PublicKey, gw *gateway.Gateway, target *url.URL, transport http.RoundTripper) (*connection, error) {
	address, entries, valid := probe.ParseEntryAddress(os.Getenv("AGENT_ENTRY_ADDRESS"))
	if !valid {
		return nil, errors.New("AGENT_ENTRY_ADDRESS is invalid, expected host:port or a comma separated list of entry=host:port")
	}
	roots, err := entryRoots()
	if err != nil {
		return nil, err
	}
	c := &connection{link: link, linked: linked, out: out, epoch: ids.New("ep_"), traffic: &probe.Traffic{}, admin: gw.Admin()}
	c.probes = &probe.Receiver{Key: key, Site: c.site, Lookup: c.lookup, Report: c.report, Traffic: c.traffic}
	c.sender = &probe.Sender{Hostname: c.hostname, Address: address, Entries: entries, Roots: roots, Origin: target, OriginTransport: transport}
	return c, nil
}

func (c *connection) identity() *agentlink.Identity {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != nil && time.Since(c.loaded) < identityTTL {
		return c.cached
	}
	c.loaded = time.Now()
	if id, err := agentlink.Load(stateDir()); err == nil {
		c.cached = id
	} else {
		c.cached = nil
	}
	return c.cached
}

func (c *connection) site() string {
	if id := c.identity(); id != nil && c.linked {
		return id.SiteID
	}
	return ""
}

func (c *connection) hostname() string {
	if id := c.identity(); id != nil {
		return id.Hostname
	}
	return ""
}

func (c *connection) lookup(requestID string) (probe.Decision, bool) {
	if requestID == "" {
		return probe.Decision{}, false
	}
	req, err := http.NewRequest(http.MethodGet, "/internal/v1/decisions/"+url.PathEscape(requestID), nil)
	if err != nil {
		return probe.Decision{}, false
	}
	reply := &recorded{header: http.Header{}}
	c.admin.ServeHTTP(reply, req)
	var rec gateway.Record
	if reply.status != http.StatusOK || json.Unmarshal(reply.body.Bytes(), &rec) != nil || rec.RequestID != requestID {
		return probe.Decision{}, false
	}
	return probe.Decision{
		Applied: rec.Applied, Action: rec.Action, WouldAction: rec.WouldAction, ReasonCode: rec.ReasonCode, RuleID: rec.RuleID,
		RouteID: rec.RouteID, Mode: rec.Mode, PolicyVersion: rec.PolicyVersion, Forwarded: rec.Applied == "allow" && rec.UpstreamNS > 0,
	}, true
}

func (c *connection) report(arrival probe.Arrival) {
	if !c.linked {
		return
	}
	go func() {
		pause := 500 * time.Millisecond
		for range arrivalAttempts {
			id := c.identity()
			if id == nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := c.link.ReportArrival(ctx, id, arrival)
			cancel()
			var rejected *agentlink.Rejected
			if err == nil || errors.As(err, &rejected) && rejected.Status < 500 {
				return
			}
			time.Sleep(pause)
			pause *= 2
		}
	}()
}

func (c *connection) direct(next http.Handler) http.Handler {
	return c.probes.Wrap(func(*http.Request) string { return probe.EntryInline }, next)
}

func (c *connection) behind(next http.Handler) http.Handler {
	return c.probes.Wrap(func(r *http.Request) string { return probe.ProxyEntry(tlsx.PeerName(r.TLS)) }, next)
}

func (c *connection) adapter(next func()) func() {
	return func() {
		c.traffic.Count(probe.EntryAdapter)
		if next != nil {
			next()
		}
	}
}

func same(left, right map[string]uint64) bool {
	if len(left) != len(right) {
		return false
	}
	for name, value := range left {
		if right[name] != value {
			return false
		}
	}
	return true
}

func (c *connection) run(ctx context.Context) {
	tick := time.NewTicker(trafficInterval)
	defer tick.Stop()
	sent := map[string]uint64{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		counts := c.traffic.Snapshot()
		id := c.identity()
		if id == nil || same(counts, sent) {
			continue
		}
		limited, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := c.link.ReportEntries(limited, id, c.epoch, counts)
		cancel()
		if err == nil {
			sent = counts
		}
	}
}
