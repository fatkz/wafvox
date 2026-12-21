package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"sync"

	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"wafcore/internal/engine"
	"wafcore/internal/gateway"
	"wafcore/internal/policy"
	"wafcore/internal/policysync"

	"wafcore/internal/agentcmd"
	"wafcore/internal/agentlink"
	"wafcore/internal/buildinfo"
)

func stateDir() string {
	return env("AGENT_STATE_DIR", "/var/lib/waf-agent")
}

func controlLink() (agentlink.Link, bool, error) {
	base := env("AGENT_CONTROL_URL", "")
	if base == "" {
		return agentlink.Link{}, false, nil
	}
	target, err := url.Parse(base)
	if err != nil || target.Scheme != "https" || target.Host == "" {
		return agentlink.Link{}, false, errors.New("AGENT_CONTROL_URL must be an https address")
	}
	data, err := os.ReadFile(env("AGENT_CONTROL_CA", filepath.Join(secrets(), "control", "ca.crt")))
	if err != nil {
		return agentlink.Link{}, false, errors.New("control plane root certificate could not be read")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return agentlink.Link{}, false, errors.New("control plane root certificate is invalid")
	}
	return agentlink.Link{Base: base, ServerName: env("AGENT_CONTROL_SERVER_NAME", target.Hostname()), Roots: roots}, true, nil
}

func enrollmentCode() (string, error) {
	if code := strings.TrimSpace(os.Getenv("AGENT_ENROLL_CODE")); code != "" {
		return code, nil
	}
	if path := os.Getenv("AGENT_ENROLL_CODE_FILE"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", errors.New("enrollment code file could not be read")
		}
		if code := strings.TrimSpace(string(data)); code != "" {
			return code, nil
		}
	}
	return "", errors.New("no enrollment code provided (AGENT_ENROLL_CODE or AGENT_ENROLL_CODE_FILE)")
}

func enroll(ctx context.Context, out io.Writer) error {
	link, configured, err := controlLink()
	if err != nil {
		return err
	}
	if !configured {
		return errors.New("AGENT_CONTROL_URL is not defined")
	}
	if current, err := agentlink.Load(stateDir()); err == nil && time.Now().Before(current.NotAfter) {
		fmt.Fprintf(out, "agent already enrolled, identity %s, certificate expires %s\n", current.AgentID, current.NotAfter.UTC().Format(time.RFC3339))
		return nil
	}
	code, err := enrollmentCode()
	if err != nil {
		return err
	}
	name, _ := os.Hostname()
	limited, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	id, err := link.Enroll(limited, code, env("AGENT_NAME", name), buildinfo.Version)
	if err != nil {
		return err
	}
	if err := id.Save(stateDir()); err != nil {
		return errors.New("agent identity could not be saved")
	}
	fmt.Fprintf(out, "agent enrolled, identity %s, site %s, certificate expires %s\n", id.AgentID, id.Hostname, id.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func demoEnroll(ctx context.Context, link agentlink.Link) (*agentlink.Identity, error) {
	cert, err := os.ReadFile(filepath.Join(secrets(), "origin", "tls.crt"))
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(filepath.Join(secrets(), "origin", "tls.key"))
	if err != nil {
		return nil, err
	}
	name, _ := os.Hostname()
	limited, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	id, err := link.EnrollDemo(limited, cert, key, env("AGENT_NAME", name), buildinfo.Version)
	if err != nil {
		return nil, err
	}
	if err := id.Save(stateDir()); err != nil {
		return nil, errors.New("agent identity could not be saved")
	}
	return id, nil
}

type linkState struct {
	version func() string
	health  func() string
	policy  *policyHost
	reload  chan struct{}
	join    *joiner
	rebind  func()
}

type policyHost struct {
	gw        *gateway.Gateway
	key       ed25519.PublicKey
	bootstrap *engine.Snapshot
	out       io.Writer
	swapped   func(*engine.Snapshot)
	prepare   func(*policy.Bundle) *policy.Bundle

	mu      sync.Mutex
	manager *policysync.Manager
	agent   string
	scope   policy.Scope
	said    string
}

func (h *policyHost) bind(id *agentlink.Identity) *policysync.Manager {
	h.mu.Lock()
	defer h.mu.Unlock()
	scope := policy.Scope{Tenant: id.OrganizationID, Environment: id.EnvironmentID, Site: id.SiteID}
	if h.manager != nil && h.agent == id.AgentID && h.scope == scope {
		return h.manager
	}
	if h.manager != nil {
		h.gw.SetShadow(nil)
		if h.bootstrap != h.gw.Snapshot() {
			if old := h.gw.Swap(h.bootstrap); old != nil {
				time.AfterFunc(90*time.Second, old.Close)
			}
			if h.swapped != nil {
				h.swapped(h.bootstrap)
			}
		}
		for _, name := range policysync.Files {
			os.Remove(filepath.Join(stateDir(), name))
		}
	}
	h.manager, h.agent, h.scope, h.said = policysync.New(h.key, scope, stateDir(), swapTarget{Gateway: h.gw, after: h.swapped}), id.AgentID, scope, ""
	h.manager.Prepare(h.prepare)
	h.manager.Fallback(h.bootstrap)
	if err := h.manager.Restore(); err != nil {
		fmt.Fprintln(h.out, "stored policy bundle could not be loaded:", err)
	} else if current := h.manager.Report(); current.AppliedSerial > 0 {
		fmt.Fprintf(h.out, "stored policy loaded, version %s\n", current.AppliedLabel)
	}
	return h.manager
}

func (h *policyHost) sync(ctx context.Context, link agentlink.Link, id *agentlink.Identity) {
	manager := h.bind(id)
	before := manager.Report()
	limited, cancel := context.WithTimeout(ctx, 20*time.Second)
	assignment, err := link.SyncPolicy(limited, id, before)
	cancel()
	if err != nil {
		return
	}
	failure := manager.Apply(assignment)
	after := manager.Report()
	line := ""
	switch {
	case failure != nil:
		line = "policy bundle rejected, running version kept (" + after.AppliedLabel + "): " + after.Error
	case after.AppliedSerial != before.AppliedSerial:
		line = "policy applied, version " + after.AppliedLabel
	case after.ShadowSerial != before.ShadowSerial && after.ShadowSerial != 0:
		line = fmt.Sprintf("shadow policy loaded, serial %d", after.ShadowSerial)
	case after.ShadowSerial != before.ShadowSerial:
		line = "shadow policy removed"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if line != "" && line != h.said {
		fmt.Fprintln(h.out, line)
	}
	h.said = line
}

func (h *policyHost) status(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	manager, agent, scope := h.manager, h.agent, h.scope
	h.mu.Unlock()
	out := map[string]any{"agent_id": agent, "site_id": scope.Site, "running": "", "shadow": ""}
	if current := h.gw.Snapshot(); current != nil {
		out["running"] = current.Version()
	}
	if shadow := h.gw.Shadow(); shadow != nil {
		out["shadow"] = shadow.Version()
	}
	if manager != nil {
		out["report"] = manager.Report()
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}

func report(ctx context.Context, out io.Writer, link agentlink.Link, state linkState, every time.Duration) {
	var id *agentlink.Identity
	var renewAfter time.Time
	connected, rejected := false, false
	demo := os.Getenv("AGENT_DEMO_ENROLL") == "1"
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-state.reload:
			id = nil
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
		timer.Reset(every)
		if id == nil {
			loaded, err := agentlink.Load(stateDir())
			if (err != nil || rejected) && demo {
				loaded, err = demoEnroll(ctx, link)
			}
			if state.join != nil {
				var pause time.Duration
				if loaded, pause, err = state.join.ensure(ctx, loaded, err); err != nil {
					timer.Reset(pause)
				}
			}
			if err != nil {
				continue
			}
			id, rejected = loaded, false
			if state.rebind != nil {
				state.rebind()
			}
			fmt.Fprintf(out, "agent identity loaded for the control link, identity %s\n", id.AgentID)
		}
		limited, cancel := context.WithTimeout(ctx, 10*time.Second)
		beat, err := link.Heartbeat(limited, id, buildinfo.Version, state.version(), state.health())
		cancel()
		if err != nil {
			if connected {
				fmt.Fprintln(out, "control link lost:", err)
			}
			connected = false
			var refusal *agentlink.Rejected
			if errors.As(err, &refusal) && refusal.Status == 403 {
				id, rejected = nil, true
			}
			continue
		}
		if !connected {
			fmt.Fprintln(out, "control link established")
		}
		connected, renewAfter = true, beat.RenewAfter
		if state.policy != nil {
			state.policy.sync(ctx, link, id)
		}
		if !renewAfter.IsZero() && time.Now().After(renewAfter) {
			limited, cancel := context.WithTimeout(ctx, 20*time.Second)
			next, err := link.Renew(limited, id)
			cancel()
			if err != nil {
				fmt.Fprintln(out, "certificate could not be renewed:", err)
				continue
			}
			if err := next.Save(stateDir()); err != nil {
				fmt.Fprintln(out, "renewed certificate could not be saved")
				continue
			}
			id = next
			fmt.Fprintf(out, "certificate renewed, expires %s\n", id.NotAfter.UTC().Format(time.RFC3339))
		}
	}
}

func commands(ctx context.Context, link agentlink.Link, executor *agentcmd.Executor, changed <-chan struct{}) {
	commandLoop(ctx, changed, executor.Run,
		func() (*agentlink.Identity, error) { return agentlink.Load(stateDir()) },
		func(poll context.Context, id *agentlink.Identity, results []agentlink.CommandResult) ([]agentlink.Command, error) {
			return link.SyncCommands(poll, id, results, 20*time.Second, 5)
		})
}

func commandLoop(ctx context.Context, changed <-chan struct{}, run func(context.Context, agentlink.Command) agentlink.CommandResult,
	load func() (*agentlink.Identity, error), sync func(context.Context, *agentlink.Identity, []agentlink.CommandResult) ([]agentlink.Command, error)) {
	var results []agentlink.CommandResult
	pause := time.Second
	later := newBackground()
	for ctx.Err() == nil {
		results = append(results, later.take()...)
		id, err := load()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-changed:
			case <-time.After(2 * time.Second):
			}
			continue
		}
		poll, cancel := context.WithCancel(ctx)
		settled := make(chan struct{})
		replaced := make(chan struct{})
		woken := make(chan struct{})
		go func() {
			select {
			case <-changed:
				close(replaced)
				cancel()
			case <-later.wake:
				close(woken)
				cancel()
			case <-settled:
			}
		}()
		pending, err := sync(poll, id, results)
		close(settled)
		cancel()
		select {
		case <-replaced:
			results = results[:0]
			continue
		default:
		}
		if err != nil {
			select {
			case <-woken:
				continue
			default:
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			pause = min(pause*2, 15*time.Second)
			continue
		}
		pause, results = time.Second, results[:0]
		for _, command := range pending {
			if slowCommand(command.Kind) {
				later.start(ctx, run, command)
				continue
			}
			limited, cancel := context.WithTimeout(ctx, 15*time.Second)
			results = append(results, run(limited, command))
			cancel()
		}
	}
}
