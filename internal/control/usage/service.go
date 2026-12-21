package usage

import (
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/usagewire"
)

type Gate interface {
	Org(permission string, next core.Handler) http.HandlerFunc
	Agent(next core.AgentHandler) http.HandlerFunc
}

type Limits struct {
	RequestsPerMinute int
	InFlight          int
	StoredRows        int64
}

const DefaultSettle = 3 * time.Minute

func DefaultLimits() Limits {
	return Limits{RequestsPerMinute: 6000, InFlight: 8, StoredRows: 5_000_000}
}

type MinuteHook func(orgID, envID, siteID, agentID string, minutes []usagewire.Minute, receivedAt time.Time)

type Deps struct {
	Store     Store
	Now       func() time.Time
	Logger    *slog.Logger
	Limits    Limits
	Settle    time.Duration
	OnMinutes MinuteHook
}

type Service struct {
	store     Store
	now       func() time.Time
	logger    *slog.Logger
	limits    Limits
	settle    time.Duration
	doors     *doors
	onMinutes MinuteHook
}

func New(deps Deps) (*Service, error) {
	if deps.Store == nil {
		return nil, errors.New("usage store is required")
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.DiscardHandler)
	}
	defaults := DefaultLimits()
	if deps.Limits.RequestsPerMinute < 1 {
		deps.Limits.RequestsPerMinute = defaults.RequestsPerMinute
	}
	if deps.Limits.InFlight < 1 {
		deps.Limits.InFlight = defaults.InFlight
	}
	if deps.Limits.StoredRows < 1 {
		deps.Limits.StoredRows = defaults.StoredRows
	}
	if deps.Settle <= 0 {
		deps.Settle = DefaultSettle
	}
	return &Service{store: deps.Store, now: deps.Now, logger: deps.Logger, limits: deps.Limits, settle: deps.Settle, doors: newDoors(), onMinutes: deps.OnMinutes}, nil
}

const doorSweep = 4096

type door struct {
	window   int64
	count    int
	inFlight int
}

type doors struct {
	mu    sync.Mutex
	items map[string]*door
}

func newDoors() *doors {
	return &doors{items: map[string]*door{}}
}

func (d *doors) enter(org string, now time.Time, limits Limits) string {
	window := now.Unix() / 60
	d.mu.Lock()
	defer d.mu.Unlock()
	entry := d.items[org]
	if entry == nil {
		if len(d.items) >= doorSweep {
			for name, other := range d.items {
				if other.inFlight == 0 && other.window != window {
					delete(d.items, name)
				}
			}
		}
		entry = &door{window: window}
		d.items[org] = entry
	}
	if entry.window != window {
		entry.window, entry.count = window, 0
	}
	if entry.count >= limits.RequestsPerMinute {
		return "USAGE_RATE_LIMITED"
	}
	if entry.inFlight >= limits.InFlight {
		return "USAGE_BUSY"
	}
	entry.count++
	entry.inFlight++
	return ""
}

func (d *doors) leave(org string) {
	d.mu.Lock()
	if entry := d.items[org]; entry != nil && entry.inFlight > 0 {
		entry.inFlight--
	}
	d.mu.Unlock()
}

func permitted(actor *core.Actor, permission string) bool {
	return actor.Can(permission)
}

func scope(actor *core.Actor, permission string) (string, error) {
	if actor == nil || !core.UUID.MatchString(actor.OrgID) {
		return "", reject(http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	}
	if !permitted(actor, permission) {
		return "", reject(http.StatusForbidden, "PERMISSION_DENIED")
	}
	return actor.OrgID, nil
}

func environmentOf(actor *core.Actor, requested string) (string, error) {
	if requested != "" && !core.UUID.MatchString(requested) {
		return "", invalid("ENVIRONMENT_INVALID")
	}
	if actor.Environment != "" {
		return actor.Environment, nil
	}
	return requested, nil
}

func actorID(actor *core.Actor) string {
	if actor.Kind == "api_key" {
		return actor.KeyID
	}
	return actor.UserID
}

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func stampOptional(at time.Time) *string {
	if at.IsZero() {
		return nil
	}
	text := stamp(at)
	return &text
}

func textOptional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
