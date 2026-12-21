package alerts

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/control/core"
	"wafcore/internal/ids"
)

const (
	defaultLimit = 50
	maxLimit     = 200
	maintenance  = time.Hour
	quietSpan    = time.Hour
	quietKeys    = 4096
)

type Service struct {
	store     Store
	clock     Clock
	feeds     []Feed
	logger    *slog.Logger
	sealer    *sealer
	guard     *Guard
	sender    *sender
	limits    Limits
	interval  time.Duration
	poll      time.Duration
	product   string
	publicURL string

	mu         sync.Mutex
	slots      map[string]int64
	spoken     map[string]time.Time
	swept      time.Time
	everRan    bool
	cursor     string
	roundKnown bool
	roundSlot  int64
	everFull   bool
	lastFull   time.Time
	running    atomic.Bool
	inFlight   chan struct{}
	workers    sync.WaitGroup

	rounds, roundsBusy, roundsCut, roundsOver, lastRoundMS, lastRoundOrgs, unreadable atomic.Int64

	evaluations, slotsLost, sourceErrors, rejected, opened, merged, resolved, suppressed, notices atomic.Int64
	queued, dropped, mailed, mailDropped, attempts, delivered, retried, failed, refused           atomic.Int64
}

func fill(limits Limits) Limits {
	base := DefaultLimits()
	choose := func(value *int, fallback int) {
		if *value < 1 {
			*value = fallback
		}
	}
	span := func(value *time.Duration, fallback time.Duration) {
		if *value <= 0 {
			*value = fallback
		}
	}
	choose(&limits.Rules, base.Rules)
	choose(&limits.Endpoints, base.Endpoints)
	choose(&limits.OpenAlerts, base.OpenAlerts)
	choose(&limits.FindingsPerFeed, base.FindingsPerFeed)
	choose(&limits.QueuePerEndpoint, base.QueuePerEndpoint)
	choose(&limits.MailPerHour, base.MailPerHour)
	choose(&limits.MailRecipients, base.MailRecipients)
	choose(&limits.PerOrg, base.PerOrg)
	choose(&limits.PerOrgTarget, base.PerOrgTarget)
	choose(&limits.PerTarget, base.PerTarget)
	choose(&limits.EvaluateWorkers, base.EvaluateWorkers)
	span(&limits.FullRound, base.FullRound)
	choose(&limits.Workers, base.Workers)
	choose(&limits.Attempts, base.Attempts)
	choose(&limits.TestsPerMinute, base.TestsPerMinute)
	span(&limits.AttemptTimeout, base.AttemptTimeout)
	span(&limits.BackoffBase, base.BackoffBase)
	span(&limits.BackoffMax, base.BackoffMax)
	span(&limits.Deadline, base.Deadline)
	span(&limits.Retention, base.Retention)
	span(&limits.EvaluateTimeout, base.EvaluateTimeout)
	if limits.ResponseBytes < 1 {
		limits.ResponseBytes = base.ResponseBytes
	}
	if limits.Lease < limits.AttemptTimeout+10*time.Second {
		limits.Lease = limits.AttemptTimeout + 30*time.Second
	}
	return limits
}

func New(deps Deps) (*Service, error) {
	if deps.Store == nil {
		return nil, errors.New("alert store is required")
	}
	sealed, err := newSealer(deps.SecretKey)
	if err != nil {
		return nil, err
	}
	guard, err := NewGuard(deps.Allow, deps.Resolver)
	if err != nil {
		return nil, err
	}
	for _, feed := range deps.Feeds {
		if feed.Name == "" || feed.Source == nil || len(feed.Kinds) == 0 {
			return nil, errors.New("every alert source needs a name, its kinds and a source")
		}
		for _, kind := range feed.Kinds {
			if _, known := specOf(kind); !known {
				return nil, errors.New("alert source " + feed.Name + " declares an unknown kind")
			}
		}
	}
	if deps.Interval == 0 {
		deps.Interval = time.Minute
	}
	if deps.Interval < time.Second || deps.Interval%time.Second != 0 {
		return nil, errors.New("evaluation interval must be a whole number of seconds")
	}
	if deps.Poll <= 0 {
		deps.Poll = 5 * time.Second
	}
	if deps.Clock == nil {
		deps.Clock = systemClock{}
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if deps.Product == "" {
		deps.Product = "wafcore"
	}
	limits := fill(deps.Limits)
	return &Service{
		store: deps.Store, clock: deps.Clock, feeds: append([]Feed(nil), deps.Feeds...), logger: deps.Logger, sealer: sealed, guard: guard,
		sender: &sender{guard: guard, roots: deps.RootCAs, dial: deps.Dial, timeout: limits.AttemptTimeout, limit: limits.ResponseBytes},
		limits: limits, interval: deps.Interval, poll: deps.Poll, product: deps.Product, publicURL: strings.TrimRight(deps.PublicURL, "/"),
		slots: map[string]int64{}, spoken: map[string]time.Time{}, inFlight: make(chan struct{}, limits.Workers),
	}, nil
}

func (s *Service) Stats() Counters {
	return Counters{
		Rounds: s.rounds.Load(), RoundsBusy: s.roundsBusy.Load(), RoundsCut: s.roundsCut.Load(), RoundsOverInterval: s.roundsOver.Load(),
		LastRoundMS: s.lastRoundMS.Load(), LastRoundOrganisations: s.lastRoundOrgs.Load(), UnreadableEndpoints: s.unreadable.Load(),
		Evaluations: s.evaluations.Load(), SlotsLost: s.slotsLost.Load(), SourceErrors: s.sourceErrors.Load(), FindingsRejected: s.rejected.Load(),
		AlertsOpened: s.opened.Load(), AlertsMerged: s.merged.Load(), AlertsResolved: s.resolved.Load(), AlertsSuppressed: s.suppressed.Load(), Notices: s.notices.Load(),
		Queued: s.queued.Load(), Dropped: s.dropped.Load(), Mailed: s.mailed.Load(), MailDropped: s.mailDropped.Load(),
		Attempts: s.attempts.Load(), Delivered: s.delivered.Load(), Retried: s.retried.Load(), Failed: s.failed.Load(), Refused: s.refused.Load(),
	}
}

func plain(value string, longest int) (string, bool) {
	if !utf8.ValidString(value) {
		return "", false
	}
	text := strings.TrimSpace(value)
	if utf8.RuneCountInString(text) > longest || strings.ContainsFunc(text, unicode.IsControl) {
		return "", false
	}
	return text, true
}

func pageLimit(limit int) int {
	if limit < 1 {
		return defaultLimit
	}
	return min(limit, maxLimit)
}

func ruleView(rule Rule) RuleView {
	return RuleView{
		ID: rule.ID, Kind: rule.Kind, Enabled: rule.Enabled, Severity: rule.Severity, Threshold: primary(rule), Thresholds: cloneNumbers(rule.Thresholds),
		CooldownSeconds: rule.CooldownSeconds, ResolveAfter: rule.ResolveAfter, Channels: append([]string{}, rule.Channels...), Default: rule.Default,
		Revision: rule.Revision, CreatedAt: stamp(rule.CreatedAt), UpdatedAt: stamp(rule.UpdatedAt),
	}
}

func alertView(alert Alert, now time.Time) AlertView {
	view := AlertView{
		ID: alert.ID, RuleID: alert.RuleID, Kind: alert.Kind, Severity: alert.Severity, State: ViewOpen, Key: alert.Key, SiteID: textOptional(alert.SiteID), AgentID: textOptional(alert.AgentID),
		Numbers: cloneNumbers(alert.Numbers), Codes: cloneCodes(alert.Codes), Occurrences: alert.Occurrences, OpenedAt: stamp(alert.OpenedAt),
		FirstSeenAt: stamp(alert.FirstSeen), LastSeenAt: stamp(alert.LastSeen), RecoveredAt: stampOptional(alert.ResolvedAt), Resolution: alert.Resolution,
	}
	switch {
	case alert.State == StateResolved:
		view.State = ViewRecovered
	case alert.Muted(now):
		view.State, view.MutedUntil, view.MuteReason = ViewMuted, stampOptional(alert.MutedUntil), alert.MuteReason
	}
	return view
}

func (s *Service) Rules(ctx context.Context, actor *Actor) ([]RuleView, error) {
	org, err := scope(actor, canRead)
	if err != nil {
		return nil, err
	}
	found, err := s.store.Rules(ctx, org, s.clock.Now())
	if err != nil {
		return nil, err
	}
	out := make([]RuleView, 0, len(found))
	for _, rule := range found {
		out = append(out, ruleView(rule))
	}
	return out, nil
}

func ruleSummary(rule Rule) map[string]any {
	return map[string]any{
		"kind": rule.Kind, "enabled": rule.Enabled, "severity": rule.Severity, "thresholds": cloneNumbers(rule.Thresholds),
		"cooldown_seconds": rule.CooldownSeconds, "resolve_after": rule.ResolveAfter, "channels": append([]string{}, rule.Channels...),
	}
}

func (s *Service) CreateRule(ctx context.Context, actor *Actor, in RuleInput) (RuleView, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return RuleView{}, err
	}
	spec, known := specOf(in.Kind)
	if !known {
		return RuleView{}, invalid("RULE_KIND_UNKNOWN")
	}
	now := s.clock.Now()
	rule := defaultRule(spec, now)
	rule.Default, rule.UpdatedBy = false, actorID(actor)
	if rule.Thresholds, err = checkThresholds(spec, nil, in.Thresholds); err != nil {
		return RuleView{}, err
	}
	if in.Enabled != nil {
		rule.Enabled = *in.Enabled
	}
	if in.Severity != nil {
		rule.Severity = *in.Severity
	}
	if in.CooldownSeconds != nil {
		rule.CooldownSeconds = *in.CooldownSeconds
	}
	if in.ResolveAfter != nil {
		rule.ResolveAfter = *in.ResolveAfter
	}
	if !contains(severities, rule.Severity) {
		return RuleView{}, invalid("SEVERITY_INVALID")
	}
	if err := checkTiming(rule.CooldownSeconds, rule.ResolveAfter); err != nil {
		return RuleView{}, err
	}
	if in.Channels != nil {
		if rule.Channels, err = checkChannels(in.Channels); err != nil {
			return RuleView{}, err
		}
	}
	entry := AuditEntry{Actor: actor, Action: "alert.rule_create", TargetType: "alert_rule", TargetID: rule.ID, Summary: ruleSummary(rule)}
	stored, err := s.store.CreateRule(ctx, org, rule, s.limits.Rules, entry)
	switch {
	case errors.Is(err, ErrLimit):
		return RuleView{}, reject(http.StatusConflict, "RULE_LIMIT_REACHED")
	case errors.Is(err, ErrNotFound):
		return RuleView{}, reject(http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	case err != nil:
		return RuleView{}, err
	}
	return ruleView(stored), nil
}

func (s *Service) UpdateRule(ctx context.Context, actor *Actor, id string, in RulePatch) (RuleView, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return RuleView{}, err
	}
	if !ruleShape.MatchString(id) {
		return RuleView{}, reject(http.StatusNotFound, "RULE_UNKNOWN")
	}
	now := s.clock.Now()
	stored, err := s.store.UpdateRule(ctx, org, id, func(current Rule) (Rule, AuditEntry, error) {
		spec, known := specOf(current.Kind)
		if !known {
			return current, AuditEntry{}, invalid("RULE_KIND_UNKNOWN")
		}
		next := cloneRule(current)
		var err error
		if next.Thresholds, err = checkThresholds(spec, current.Thresholds, in.Thresholds); err != nil {
			return current, AuditEntry{}, err
		}
		if in.Enabled != nil {
			next.Enabled = *in.Enabled
		}
		if in.Severity != nil {
			next.Severity = *in.Severity
		}
		if in.CooldownSeconds != nil {
			next.CooldownSeconds = *in.CooldownSeconds
		}
		if in.ResolveAfter != nil {
			next.ResolveAfter = *in.ResolveAfter
		}
		if !contains(severities, next.Severity) {
			return current, AuditEntry{}, invalid("SEVERITY_INVALID")
		}
		if err := checkTiming(next.CooldownSeconds, next.ResolveAfter); err != nil {
			return current, AuditEntry{}, err
		}
		if in.Channels != nil {
			if next.Channels, err = checkChannels(in.Channels); err != nil {
				return current, AuditEntry{}, err
			}
		}
		next.UpdatedAt, next.UpdatedBy = now, actorID(actor)
		return next, AuditEntry{Actor: actor, Action: "alert.rule_update", TargetType: "alert_rule", TargetID: id, Summary: ruleSummary(next)}, nil
	})
	if errors.Is(err, ErrNotFound) {
		return RuleView{}, reject(http.StatusNotFound, "RULE_UNKNOWN")
	}
	if err != nil {
		return RuleView{}, err
	}
	return ruleView(stored), nil
}

func (s *Service) DeleteRule(ctx context.Context, actor *Actor, id string) error {
	org, err := scope(actor, canManage)
	if err != nil {
		return err
	}
	if !ruleShape.MatchString(id) {
		return reject(http.StatusNotFound, "RULE_UNKNOWN")
	}
	kind := ""
	if found, err := s.store.Rules(ctx, org, s.clock.Now()); err == nil {
		for _, rule := range found {
			if rule.ID == id {
				kind = rule.Kind
			}
		}
	}
	err = s.store.DeleteRule(ctx, org, id, AuditEntry{Actor: actor, Action: "alert.rule_delete", TargetType: "alert_rule", TargetID: id, Summary: map[string]any{"kind": kind}})
	if errors.Is(err, ErrNotFound) {
		return reject(http.StatusNotFound, "RULE_UNKNOWN")
	}
	return err
}

func (s *Service) Alerts(ctx context.Context, actor *Actor, query AlertQuery) ([]AlertView, error) {
	org, err := scope(actor, canRead)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now()
	filter := AlertFilter{At: now, Kind: query.Kind, Severity: query.Severity, SiteID: query.SiteID, RuleID: query.RuleID, After: query.After, Limit: pageLimit(query.Limit)}
	switch query.State {
	case "":
	case ViewOpen:
		filter.State, filter.Muted = StateFiring, -1
	case ViewMuted:
		filter.State, filter.Muted = StateFiring, 1
	case ViewRecovered, StateResolved:
		filter.State = StateResolved
	case StateFiring:
		filter.State = StateFiring
	default:
		return nil, invalid("FILTER_INVALID")
	}
	_, known := specOf(query.Kind)
	if query.Kind != "" && !known || query.Severity != "" && !contains(severities, query.Severity) ||
		query.SiteID != "" && !core.UUID.MatchString(query.SiteID) || query.RuleID != "" && !ruleShape.MatchString(query.RuleID) {
		return nil, invalid("FILTER_INVALID")
	}
	if query.After != "" && !alertShape.MatchString(query.After) {
		return nil, invalid("CURSOR_INVALID")
	}
	found, err := s.store.Alerts(ctx, org, filter)
	if err != nil {
		return nil, err
	}
	out := make([]AlertView, 0, len(found))
	for _, alert := range found {
		out = append(out, alertView(alert, now))
	}
	return out, nil
}

func (s *Service) mute(ctx context.Context, actor *Actor, id string, mute Mute, entry AuditEntry) (AlertView, error) {
	stored, err := s.store.SetMute(ctx, actor.OrgID, id, mute, entry)
	switch {
	case errors.Is(err, ErrNotFound):
		return AlertView{}, reject(http.StatusNotFound, "ALERT_UNKNOWN")
	case errors.Is(err, ErrConflict):
		return AlertView{}, reject(http.StatusConflict, "ALERT_NOT_FIRING")
	case err != nil:
		return AlertView{}, err
	}
	return alertView(stored, s.clock.Now()), nil
}

func (s *Service) Mute(ctx context.Context, actor *Actor, id string, in MuteInput) (AlertView, error) {
	if _, err := scope(actor, canManage); err != nil {
		return AlertView{}, err
	}
	if !alertShape.MatchString(id) {
		return AlertView{}, reject(http.StatusNotFound, "ALERT_UNKNOWN")
	}
	now := s.clock.Now()
	var until time.Time
	switch {
	case in.Minutes != nil && in.Until == nil:
		if *in.Minutes < 1 || *in.Minutes > MaxMuteMinutes {
			return AlertView{}, invalid("MUTE_INVALID")
		}
		until = now.Add(time.Duration(*in.Minutes) * time.Minute)
	case in.Until != nil && in.Minutes == nil:
		parsed, err := time.Parse(time.RFC3339, *in.Until)
		if err != nil || !parsed.After(now) || parsed.After(now.Add(MaxMuteMinutes*time.Minute)) {
			return AlertView{}, invalid("MUTE_INVALID")
		}
		until = parsed.UTC()
	default:
		return AlertView{}, invalid("MUTE_INVALID")
	}
	reason := ""
	if in.Reason != nil {
		text, ok := plain(*in.Reason, MaxReasonLength)
		if !ok {
			return AlertView{}, invalid("MUTE_REASON_INVALID")
		}
		reason = text
	}
	entry := AuditEntry{Actor: actor, Action: "alert.mute", TargetType: "alert", TargetID: id, Reason: reason, Summary: map[string]any{"until": stamp(until)}}
	return s.mute(ctx, actor, id, Mute{Until: until.Truncate(time.Second), Reason: reason, By: actorID(actor)}, entry)
}

func (s *Service) Unmute(ctx context.Context, actor *Actor, id string) (AlertView, error) {
	if _, err := scope(actor, canManage); err != nil {
		return AlertView{}, err
	}
	if !alertShape.MatchString(id) {
		return AlertView{}, reject(http.StatusNotFound, "ALERT_UNKNOWN")
	}
	return s.mute(ctx, actor, id, Mute{}, AuditEntry{Actor: actor, Action: "alert.unmute", TargetType: "alert", TargetID: id})
}

func maskedURL(target string) string {
	return "https://" + strings.TrimSuffix(target, ":443") + "/***"
}

func endpointView(endpoint Endpoint) EndpointView {
	return EndpointView{
		ID: endpoint.ID, Kind: endpoint.Kind, URL: maskedURL(endpoint.Target), Target: endpoint.Target, Enabled: endpoint.Enabled, SecretVersion: endpoint.SecretVersion, ConsecutiveFailures: endpoint.ConsecutiveFailures,
		LastStatusClass: endpoint.LastStatusClass, LastDeliveryAt: stampOptional(endpoint.LastDeliveryAt), CreatedAt: stamp(endpoint.CreatedAt), UpdatedAt: stamp(endpoint.UpdatedAt),
	}
}

func (s *Service) target(kind, raw string) (string, string, error) {
	checked, err := s.guard.Inspect(strings.TrimSpace(raw))
	switch class := RefusalClass(err); {
	case err == nil && !provided(kind, checked):
		return "", "", invalid("WEBHOOK_PROVIDER_MISMATCH")
	case err == nil:
		return checked.URL.String(), checked.Address(), nil
	case class == "syntax" || class == "scheme" || class == "userinfo" || class == "port":
		return "", "", invalid("WEBHOOK_URL_INVALID")
	}
	return "", "", invalid("WEBHOOK_TARGET_FORBIDDEN")
}

func (s *Service) place(endpoint *Endpoint, address, target string) error {
	sealed, digest, err := s.sealer.sealAddress(endpoint.Org, endpoint.ID, address)
	if err != nil {
		return err
	}
	endpoint.Target, endpoint.SealedURL, endpoint.URLDigest = target, sealed, digest
	return nil
}

func (s *Service) Endpoints(ctx context.Context, actor *Actor) ([]EndpointView, error) {
	org, err := scope(actor, canRead)
	if err != nil {
		return nil, err
	}
	found, err := s.store.Endpoints(ctx, org)
	if err != nil {
		return nil, err
	}
	out := make([]EndpointView, 0, len(found))
	for _, endpoint := range found {
		out = append(out, endpointView(endpoint))
	}
	return out, nil
}

func (s *Service) CreateEndpoint(ctx context.Context, actor *Actor, in EndpointInput) (EndpointCreated, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return EndpointCreated{}, err
	}
	kind := in.Kind
	if kind == "" {
		kind = ChannelWebhook
	}
	if !contains(endpointKinds, kind) {
		return EndpointCreated{}, invalid("WEBHOOK_KIND_INVALID")
	}
	address, target, err := s.target(kind, in.URL)
	if err != nil {
		return EndpointCreated{}, err
	}
	now := s.clock.Now()
	endpoint := Endpoint{ID: ids.NewAt("whk_", now), Org: org, Kind: kind, Enabled: in.Enabled == nil || *in.Enabled, SecretVersion: 1, CreatedAt: now, UpdatedAt: now, UpdatedBy: actorID(actor)}
	if err := s.place(&endpoint, address, target); err != nil {
		return EndpointCreated{}, err
	}
	shown, err := newSecret()
	if err != nil {
		return EndpointCreated{}, err
	}
	if endpoint.Sealed, err = s.sealer.seal(purposeSecret, org, endpoint.ID, shown); err != nil {
		return EndpointCreated{}, err
	}
	entry := AuditEntry{Actor: actor, Action: "alert.webhook_create", TargetType: "alert_webhook", TargetID: endpoint.ID, Summary: map[string]any{"kind": kind, "target": target, "enabled": endpoint.Enabled}}
	stored, err := s.store.CreateEndpoint(ctx, org, endpoint, s.limits.Endpoints, entry)
	switch {
	case errors.Is(err, ErrLimit):
		return EndpointCreated{}, reject(http.StatusConflict, "WEBHOOK_LIMIT_REACHED")
	case errors.Is(err, ErrDuplicate):
		return EndpointCreated{}, reject(http.StatusConflict, "WEBHOOK_DUPLICATE")
	case errors.Is(err, ErrNotFound):
		return EndpointCreated{}, reject(http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	case err != nil:
		return EndpointCreated{}, err
	}
	if kind != ChannelWebhook {
		shown = ""
	}
	return EndpointCreated{EndpointView: endpointView(stored), Secret: shown}, nil
}

func (s *Service) change(ctx context.Context, actor *Actor, id string, apply func(current Endpoint, now time.Time) (Endpoint, AuditEntry, error)) (Endpoint, error) {
	org, err := scope(actor, canManage)
	if err != nil {
		return Endpoint{}, err
	}
	if !endpointShape.MatchString(id) {
		return Endpoint{}, reject(http.StatusNotFound, "WEBHOOK_UNKNOWN")
	}
	now := s.clock.Now()
	stored, err := s.store.UpdateEndpoint(ctx, org, id, now, func(current Endpoint) (Endpoint, AuditEntry, error) {
		next, entry, err := apply(current, now)
		next.UpdatedAt, next.UpdatedBy = now, actorID(actor)
		return next, entry, err
	})
	if errors.Is(err, ErrNotFound) {
		return Endpoint{}, reject(http.StatusNotFound, "WEBHOOK_UNKNOWN")
	}
	if errors.Is(err, ErrDuplicate) {
		return Endpoint{}, reject(http.StatusConflict, "WEBHOOK_DUPLICATE")
	}
	return stored, err
}

func (s *Service) UpdateEndpoint(ctx context.Context, actor *Actor, id string, in EndpointPatch) (EndpointView, error) {
	if _, err := scope(actor, canManage); err != nil {
		return EndpointView{}, err
	}
	stored, err := s.change(ctx, actor, id, func(current Endpoint, _ time.Time) (Endpoint, AuditEntry, error) {
		if in.URL != nil {
			address, target, err := s.target(current.Kind, *in.URL)
			if err != nil {
				return current, AuditEntry{}, err
			}
			if err := s.place(&current, address, target); err != nil {
				return current, AuditEntry{}, err
			}
		}
		if in.Enabled != nil {
			current.Enabled = *in.Enabled
		}
		return current, AuditEntry{Actor: actor, Action: "alert.webhook_update", TargetType: "alert_webhook", TargetID: id, Summary: map[string]any{"target": current.Target, "enabled": current.Enabled}}, nil
	})
	if err != nil {
		return EndpointView{}, err
	}
	return endpointView(stored), nil
}

func (s *Service) RotateSecret(ctx context.Context, actor *Actor, id string) (EndpointCreated, error) {
	shown, err := newSecret()
	if err != nil {
		return EndpointCreated{}, err
	}
	stored, err := s.change(ctx, actor, id, func(current Endpoint, _ time.Time) (Endpoint, AuditEntry, error) {
		if current.Kind != ChannelWebhook {
			return current, AuditEntry{}, reject(http.StatusConflict, "WEBHOOK_SECRET_NOT_USED")
		}
		sealed, err := s.sealer.seal(purposeSecret, current.Org, current.ID, shown)
		if err != nil {
			return current, AuditEntry{}, err
		}
		current.Sealed, current.SecretVersion = sealed, current.SecretVersion+1
		return current, AuditEntry{Actor: actor, Action: "alert.webhook_secret_rotate", TargetType: "alert_webhook", TargetID: id, Summary: map[string]any{"secret_version": current.SecretVersion}}, nil
	})
	if err != nil {
		return EndpointCreated{}, err
	}
	return EndpointCreated{EndpointView: endpointView(stored), Secret: shown}, nil
}

func (s *Service) DeleteEndpoint(ctx context.Context, actor *Actor, id string) error {
	org, err := scope(actor, canManage)
	if err != nil {
		return err
	}
	if !endpointShape.MatchString(id) {
		return reject(http.StatusNotFound, "WEBHOOK_UNKNOWN")
	}
	err = s.store.DeleteEndpoint(ctx, org, id, AuditEntry{Actor: actor, Action: "alert.webhook_delete", TargetType: "alert_webhook", TargetID: id})
	if errors.Is(err, ErrNotFound) {
		return reject(http.StatusNotFound, "WEBHOOK_UNKNOWN")
	}
	return err
}

func deliveryView(row Delivery) DeliveryView {
	view := DeliveryView{
		ID: row.ID, AlertID: textOptional(row.AlertID), RuleID: textOptional(row.RuleID), EndpointID: textOptional(row.EndpointID), Channel: row.Channel, Event: row.Event,
		Sequence: row.Sequence, State: row.State, Attempts: row.Attempts, StatusClass: row.StatusClass, ErrorClass: row.ErrorClass, DurationMS: row.DurationMS,
		Recipients: row.Recipients, CreatedAt: stamp(row.CreatedAt), FinishedAt: stampOptional(row.FinishedAt),
	}
	if row.State == DeliveryQueued {
		view.NextAttemptAt = stampOptional(row.NextAttemptAt)
	}
	return view
}

func (s *Service) Deliveries(ctx context.Context, actor *Actor, query DeliveryQuery) ([]DeliveryView, error) {
	org, err := scope(actor, canRead)
	if err != nil {
		return nil, err
	}
	states := []string{DeliveryQueued, DeliverySending, DeliveryDelivered, DeliveryFailed, DeliveryDropped, DeliveryExpired}
	if query.AlertID != "" && !alertShape.MatchString(query.AlertID) || query.EndpointID != "" && !endpointShape.MatchString(query.EndpointID) ||
		query.Channel != "" && !contains(endpointKinds, query.Channel) && query.Channel != ChannelEmail || query.State != "" && !contains(states, query.State) {
		return nil, invalid("FILTER_INVALID")
	}
	if query.After != "" && !deliveryShape.MatchString(query.After) {
		return nil, invalid("CURSOR_INVALID")
	}
	found, err := s.store.Deliveries(ctx, org, DeliveryFilter{AlertID: query.AlertID, EndpointID: query.EndpointID, Channel: query.Channel, State: query.State, After: query.After, Limit: pageLimit(query.Limit)})
	if err != nil {
		return nil, err
	}
	out := make([]DeliveryView, 0, len(found))
	for _, row := range found {
		out = append(out, deliveryView(row))
	}
	return out, nil
}

func (s *Service) PurgeOrganisation(ctx context.Context, org string) error {
	if !core.UUID.MatchString(org) {
		return ErrNotFound
	}
	s.mu.Lock()
	delete(s.slots, org)
	s.mu.Unlock()
	return s.store.Purge(ctx, org)
}
