package agentlink

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"wafcore/internal/aisample"
	"wafcore/internal/modelwire"
)

const (
	deciderRecheck   = 5 * time.Second
	deciderIdle      = 90 * time.Second
	deciderIdleConns = 64
)

type Decider struct {
	link Link
	load func() (*Identity, error)
	now  func() time.Time

	mu      sync.Mutex
	client  *http.Client
	cert    []byte
	checked time.Time
	stale   bool
}

func (l Link) Decider(load func() (*Identity, error)) *Decider {
	return &Decider{link: l, load: load, now: time.Now}
}

func (d *Decider) build(id *Identity) (*http.Client, error) {
	if d.link.Roots == nil {
		return nil, errors.New("no trusted root certificate for the management service")
	}
	pair, err := tls.X509KeyPair(id.CertPEM, id.KeyPEM)
	if err != nil {
		return nil, ErrIdentity
	}
	timeout := d.link.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: d.link.Roots, ServerName: d.link.ServerName, Certificates: []tls.Certificate{pair}},
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     deciderIdle,
		MaxIdleConns:        deciderIdleConns,
		MaxIdleConnsPerHost: deciderIdleConns,
		ForceAttemptHTTP2:   false,
	}}, nil
}

func (d *Decider) ready() (*http.Client, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if d.client != nil && !d.stale && now.Sub(d.checked) < deciderRecheck {
		return d.client, nil
	}
	id, err := d.load()
	if err != nil || id == nil {
		if d.client != nil && !d.stale {
			d.checked = now
			return d.client, nil
		}
		return nil, ErrIdentity
	}
	d.checked, d.stale = now, false
	if d.client != nil && bytes.Equal(d.cert, id.CertPEM) {
		return d.client, nil
	}
	next, err := d.build(id)
	if err != nil {
		return nil, err
	}
	if d.client != nil {
		d.client.CloseIdleConnections()
	}
	d.client, d.cert = next, append([]byte(nil), id.CertPEM...)
	return d.client, nil
}

func (d *Decider) Decide(ctx context.Context, in modelwire.Request) (modelwire.Reply, error) {
	client, err := d.ready()
	if err != nil {
		return modelwire.Reply{}, err
	}
	if in.Samples == nil {
		in.Samples = []aisample.Sample{}
	}
	var out modelwire.Reply
	err = d.link.send(ctx, client, modelwire.Path, in, &out, http.StatusOK, 64<<10)
	var rejected *Rejected
	denied := errors.As(err, &rejected) && (rejected.Status == http.StatusUnauthorized || rejected.Status == http.StatusForbidden)
	if denied || errors.Is(err, ErrUnreachable) && ctx.Err() == nil {
		d.mu.Lock()
		d.stale = true
		d.mu.Unlock()
	}
	if err != nil {
		return modelwire.Reply{}, err
	}
	return out, nil
}

func (d *Decider) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.client != nil {
		d.client.CloseIdleConnections()
	}
}
