package offence

import (
	"context"
	"time"
)

const (
	Counted          = "counted"
	StoreUnavailable = "STORE_UNAVAILABLE"
)

type Event struct {
	EventID    string
	RequestID  string
	DecisionID string
	At         time.Time
	Host       string
	Method     string
	Route      string
	Family     string
	Severity   string
	Session    string
	IP         string
	IPVerified bool
	Mode       string
	Origin     string
	Action     string
	Applied    string
}

type Enforcer interface {
	Restricted(host, method, route, session, ip string, at time.Time) (id, kind string, found bool)
	Report(ctx context.Context, event Event) string
}
