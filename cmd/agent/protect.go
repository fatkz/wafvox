package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"wafcore/internal/decisionapi"
	"wafcore/internal/enforce"
	"wafcore/internal/engine"
	"wafcore/internal/gateway"
	"wafcore/internal/guard"
	"wafcore/internal/session"
	"wafcore/internal/waf"
	"wafcore/internal/waf/registry"
	"wafcore/internal/waf/tasks"
)

type shiftedClock struct {
	offset atomic.Int64
}

func (c *shiftedClock) Now() time.Time {
	return time.Now().Add(time.Duration(c.offset.Load()))
}

type backing struct {
	decisions   decisionapi.Store
	counters    enforce.Store
	revocations session.Revocations
	evidence    guard.EvidenceStore
	registry    registry.Store
	actions     tasks.Store
	client      *redis.Client
}

func (b *backing) close() {
	if b.client != nil {
		b.client.Close()
	}
}

func (b *backing) reset(ctx context.Context, scope decisionapi.Scope) error {
	return b.wipe(ctx, scope, "enf:{", "ses:{")
}

func (b *backing) wipe(ctx context.Context, scope decisionapi.Scope, prefixes ...string) error {
	if b.client == nil {
		return errors.New("memory store cannot be reset")
	}
	for _, prefix := range prefixes {
		pattern := prefix + scope.Tenant + "/" + scope.Environment + "}:*"
		iter := b.client.Scan(ctx, 0, pattern, 500).Iterator()
		for iter.Next(ctx) {
			if err := b.client.Del(ctx, iter.Val()).Err(); err != nil {
				return err
			}
		}
		if err := iter.Err(); err != nil {
			return err
		}
	}
	return nil
}

func openBacking() (*backing, error) {
	addr := env("AGENT_REDIS_ADDR", "")
	if addr == "" {
		return &backing{decisions: decisionapi.NewMemoryStore(nil), counters: enforce.NewMemoryStore(), revocations: session.NewMemoryRevocations(), evidence: guard.NewMemoryEvidence(), registry: registry.NewMemoryStore(), actions: tasks.NewMemoryStore()}, nil
	}
	password, err := os.ReadFile(filepath.Join(secrets(), "state", "redis_password"))
	if err != nil {
		return nil, errors.New("state store password could not be read")
	}
	client := redis.NewClient(&redis.Options{
		Addr:            addr,
		Password:        strings.TrimRight(string(password), "\r\n"),
		DialTimeout:     2 * time.Second,
		ReadTimeout:     1500 * time.Millisecond,
		WriteTimeout:    time.Second,
		PoolSize:        64,
		MinIdleConns:    4,
		MaxRetries:      1,
		ConnMaxIdleTime: 5 * time.Minute,
	})
	return &backing{
		decisions: decisionapi.NewRedisStore(client, true), counters: enforce.NewRedisStore(client), revocations: session.NewRedisRevocations(client), evidence: guard.NewRedisEvidence(client),
		registry: registry.NewRedisStore(client), actions: tasks.NewRedisStore(client), client: client,
	}, nil
}

type protection struct {
	guard    *guard.Guard
	engine   *enforce.Engine
	cache    *enforce.Cache
	external *external
	tasks    *tasks.Service
	sessions *gateway.Sessions
	deny     *session.Denylist
	backing  *backing
	scope    decisionapi.Scope
	clock    *shiftedClock
	gate     *stateGate
}

func protect(ctx context.Context, out io.Writer, scope decisionapi.Scope, stores *backing, clock *shiftedClock) (*protection, error) {
	protected, err := guard.ParseProtected(env("AGENT_PROTECTED_IPS", ""))
	if err != nil {
		return nil, err
	}
	targets := []string{}
	for _, item := range strings.Split(env("AGENT_ENFORCE_TARGETS", ""), ",") {
		if item = strings.TrimSpace(item); item != "" {
			targets = append(targets, item)
		}
	}
	wait, err := parseStateWait(os.Getenv("AGENT_STATE_WAIT"))
	if err != nil {
		return nil, err
	}
	gate := newStateGate(stores.client != nil, wait, time.Now, out)
	cache := enforce.NewCache()
	counters := enforce.New(gatedCounters{Store: stores.counters, gate: gate}, enforce.Config{Now: clock.Now})
	planner, err := tasks.New(tasks.Config{
		Store: stores.actions, Now: clock.Now, WorkerID: "agent", Log: out,
		Resolve: func(context.Context, string, string, string, int) (waf.Connector, error) {
			return nil, errors.New("the agent does not call providers")
		},
	})
	if err != nil {
		return nil, err
	}
	outward := &external{scope: scope, registry: stores.registry, tasks: planner, snapshot: func() *engine.Snapshot { return nil }, now: clock.Now, log: out}
	watcher, err := guard.New(guard.Config{
		Tenant: scope.Tenant, Environment: scope.Environment, Engine: counters, Cache: cache, Evidence: stores.evidence,
		Automation: os.Getenv("AGENT_AUTOMATION") == "1", Targets: targets, External: outward, Protected: protected, Now: clock.Now, Log: out,
	})
	if err != nil {
		return nil, err
	}
	p := &protection{guard: watcher, engine: counters, cache: cache, external: outward, tasks: planner, backing: stores, scope: scope, clock: clock, gate: gate}
	if os.Getenv("AGENT_SESSIONS") != "off" {
		material, err := os.ReadFile(env("AGENT_SESSION_KEY_FILE", filepath.Join(secrets(), "session", "hmac.key")))
		if err != nil {
			return nil, errors.New("session key could not be read")
		}
		keys, err := session.Derive([]byte(strings.TrimSpace(string(material))))
		if err != nil {
			return nil, err
		}
		p.deny = session.NewDenylist()
		p.sessions = &gateway.Sessions{Keys: keys, Deny: p.deny, Revoke: func(ref string, until time.Time) {
			p.deny.Add(ref, until)
			go func() {
				limited, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
				defer cancel()
				stores.revocations.Revoke(limited, scope.Tenant, scope.Environment, ref, until)
			}()
		}}
	}
	gate.load = func(ctx context.Context) error {
		if err := watcher.Refresh(ctx); err != nil {
			return err
		}
		if p.deny == nil {
			return nil
		}
		return p.deny.Refresh(ctx, stores.revocations, scope.Tenant, scope.Environment, clock.Now())
	}
	limited, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	gate.step(limited)
	return p, nil
}

func (p *protection) run(ctx context.Context) {
	go p.gate.Run(ctx, time.Second, 5*time.Second)
	go p.guard.Run(ctx, 2*time.Second)
	if p.deny != nil {
		go p.deny.Run(ctx, p.backing.revocations, p.scope.Tenant, p.scope.Environment, 5*time.Second, p.clock.Now)
	}
}
