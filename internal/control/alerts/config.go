package alerts

import (
	"context"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"wafcore/internal/control/core"
)

const (
	HeaderTimestamp   = "X-Waf-Timestamp"
	HeaderSignature   = "X-Waf-Signature"
	HeaderEvent       = "X-Waf-Event"
	HeaderIdempotency = "Idempotency-Key"
	SignatureScheme   = "v1"
	SecretPrefix      = "whsec_"
	PayloadVersion    = 1
	UserAgent         = "wafcore-alerts/1"
)

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Gate interface {
	Org(permission string, next core.Handler) http.HandlerFunc
	OrgWide(permission string, next core.Handler) http.HandlerFunc
}

type Limits struct {
	Rules            int
	Endpoints        int
	OpenAlerts       int
	FindingsPerFeed  int
	QueuePerEndpoint int
	MailPerHour      int
	MailRecipients   int
	PerOrg           int
	PerOrgTarget     int
	PerTarget        int
	Workers          int
	EvaluateWorkers  int
	FullRound        time.Duration
	Attempts         int
	AttemptTimeout   time.Duration
	BackoffBase      time.Duration
	BackoffMax       time.Duration
	Deadline         time.Duration
	Lease            time.Duration
	ResponseBytes    int64
	TestsPerMinute   int
	Retention        time.Duration
	EvaluateTimeout  time.Duration
}

func DefaultLimits() Limits {
	return Limits{
		Rules: 64, Endpoints: 5, OpenAlerts: 500, FindingsPerFeed: 1000, QueuePerEndpoint: 50, MailPerHour: 30, MailRecipients: 20,
		PerOrg: 2, PerOrgTarget: 1, PerTarget: 8, Workers: 16, EvaluateWorkers: 8, FullRound: time.Hour, Attempts: 5, AttemptTimeout: 5 * time.Second, BackoffBase: 10 * time.Second, BackoffMax: 5 * time.Minute,
		Deadline: 30 * time.Minute, Lease: 35 * time.Second, ResponseBytes: 4096, TestsPerMinute: 6, Retention: 30 * 24 * time.Hour,
		EvaluateTimeout: 10 * time.Second,
	}
}

type Deps struct {
	Store     Store
	Clock     Clock
	Feeds     []Feed
	Logger    *slog.Logger
	SecretKey []byte
	Product   string
	PublicURL string
	Allow     []string
	RootCAs   *x509.CertPool
	Resolver  Resolver
	Dial      func(ctx context.Context, network, address string) (net.Conn, error)
	Interval  time.Duration
	Poll      time.Duration
	Limits    Limits
}

type Counters struct {
	Rounds                 int64 `json:"rounds"`
	RoundsBusy             int64 `json:"rounds_busy"`
	RoundsCut              int64 `json:"rounds_cut"`
	RoundsOverInterval     int64 `json:"rounds_over_interval"`
	LastRoundMS            int64 `json:"last_round_ms"`
	LastRoundOrganisations int64 `json:"last_round_organisations"`
	UnreadableEndpoints    int64 `json:"unreadable_endpoints"`
	Evaluations            int64 `json:"evaluations"`
	SlotsLost              int64 `json:"slots_lost"`
	SourceErrors           int64 `json:"source_errors"`
	FindingsRejected       int64 `json:"findings_rejected"`
	AlertsOpened           int64 `json:"alerts_opened"`
	AlertsMerged           int64 `json:"alerts_merged"`
	AlertsResolved         int64 `json:"alerts_resolved"`
	AlertsSuppressed       int64 `json:"alerts_suppressed"`
	Notices                int64 `json:"notices"`
	Queued                 int64 `json:"queued"`
	Dropped                int64 `json:"dropped"`
	Mailed                 int64 `json:"mailed"`
	MailDropped            int64 `json:"mail_dropped"`
	Attempts               int64 `json:"attempts"`
	Delivered              int64 `json:"delivered"`
	Retried                int64 `json:"retried"`
	Failed                 int64 `json:"failed"`
	Refused                int64 `json:"refused"`
}

type Bound struct {
	Name    string  `json:"name"`
	Number  string  `json:"number"`
	AtLeast bool    `json:"at_least"`
	Default float64 `json:"default"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
}

type KindSpec struct {
	Kind            string  `json:"kind"`
	Severity        string  `json:"severity"`
	CooldownSeconds int     `json:"cooldown_seconds"`
	ResolveAfter    int     `json:"resolve_after"`
	Bounds          []Bound `json:"bounds"`
}

const (
	MinCooldownSeconds = 60
	MaxCooldownSeconds = 7 * 24 * 3600
	MinResolveAfter    = 1
	MaxResolveAfter    = 100
	MaxMuteMinutes     = 30 * 24 * 60
	MaxReasonLength    = 250
	MaxURLLength       = 2048
	MaxBodyBytes       = 16 << 10
	MaxNumbers         = 16
	MaxCodes           = 16
)

var kindSpecs = []KindSpec{
	{Kind: KindAgentSilent, Severity: SeverityWarning, CooldownSeconds: 3600, ResolveAfter: 2, Bounds: []Bound{{Name: "minutes", Number: "silent_minutes", AtLeast: true, Default: 10, Min: 2, Max: 1440}}},
	{Kind: KindAgentCertificate, Severity: SeverityWarning, CooldownSeconds: 86400, ResolveAfter: 2, Bounds: []Bound{{Name: "days", Number: "days_left", AtLeast: false, Default: 14, Min: 1, Max: 90}}},
	{Kind: KindTrafficSurge, Severity: SeverityWarning, CooldownSeconds: 1800, ResolveAfter: 3, Bounds: []Bound{{Name: "factor_percent", Number: "ratio_percent", AtLeast: true, Default: 300, Min: 150, Max: 10000}}},
	{Kind: KindRefusalSeries, Severity: SeverityCritical, CooldownSeconds: 900, ResolveAfter: 3, Bounds: []Bound{{Name: "count", Number: "blocked_security", AtLeast: true, Default: 50, Min: 1, Max: 1000000}}},
	{Kind: KindUsageGap, Severity: SeverityWarning, CooldownSeconds: 3600, ResolveAfter: 2, Bounds: []Bound{{Name: "missing", Number: "missing", AtLeast: true, Default: 1, Min: 1, Max: 1000000000}}},
	{Kind: KindUsageConflict, Severity: SeverityCritical, CooldownSeconds: 3600, ResolveAfter: 2, Bounds: []Bound{{Name: "records", Number: "records", AtLeast: true, Default: 1, Min: 1, Max: 1000000}}},
	{Kind: KindUsageStorage, Severity: SeverityCritical, CooldownSeconds: 3600, ResolveAfter: 2},
	{Kind: KindUsageEpoch, Severity: SeverityInfo, CooldownSeconds: 3600, ResolveAfter: 2},
	{Kind: KindEventsDropped, Severity: SeverityWarning, CooldownSeconds: 3600, ResolveAfter: 3, Bounds: []Bound{{Name: "count", Number: "dropped_events", AtLeast: true, Default: 100, Min: 1, Max: 1000000000}}},
	{Kind: KindSpendCap, Severity: SeverityWarning, CooldownSeconds: 21600, ResolveAfter: 2, Bounds: []Bound{{Name: "percent", Number: "percent", AtLeast: true, Default: 80, Min: 1, Max: 1000}}},
	{Kind: KindTaskBacklog, Severity: SeverityWarning, CooldownSeconds: 1800, ResolveAfter: 3, Bounds: []Bound{{Name: "count", Number: "pending", AtLeast: true, Default: 100, Min: 1, Max: 1000000}}},
	{Kind: KindRestrictionStuck, Severity: SeverityCritical, CooldownSeconds: 3600, ResolveAfter: 2},
	{Kind: KindRefusalDisputed, Severity: SeverityInfo, CooldownSeconds: 3600, ResolveAfter: 1},
	{Kind: KindTaskOwnerless, Severity: SeverityCritical, CooldownSeconds: 1800, ResolveAfter: 2, Bounds: []Bound{{Name: "count", Number: "ownerless", AtLeast: true, Default: 1, Min: 1, Max: 1000000}}},
	{Kind: KindResponseWithheld, Severity: SeverityWarning, CooldownSeconds: 1800, ResolveAfter: 3, Bounds: []Bound{{Name: "count", Number: "withheld", AtLeast: true, Default: 1, Min: 1, Max: 1000000}}},
}

func Kinds() []KindSpec {
	out := make([]KindSpec, len(kindSpecs))
	for index, spec := range kindSpecs {
		out[index] = spec
		out[index].Bounds = append([]Bound(nil), spec.Bounds...)
	}
	return out
}

func specOf(kind string) (KindSpec, bool) {
	for _, spec := range kindSpecs {
		if spec.Kind == kind {
			return spec, true
		}
	}
	return KindSpec{}, false
}
