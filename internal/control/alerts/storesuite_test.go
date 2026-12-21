package alerts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
	"wafcore/internal/ids"
)

type seenAudit struct {
	Action   string
	ActorID  string
	TargetID string
	Reason   string
	Summary  map[string]any
}

type fixture struct {
	t          *testing.T
	store      Store
	base       time.Time
	orgA       string
	orgB       string
	actorA     *core.Actor
	actorB     *core.Actor
	ownerA     string
	ownerB     string
	analystA   string
	developerA string
	audits     func(org string) []seenAudit
	mails      func(recipient string) int
	deactivate func(org string)
	held       func(org string) int
	vacant     func() string
	occupy     func(org string)
	named      func(org string) string
	app        *core.App
}

var extraOrganisations atomic.Int64

func memoryFixture(t *testing.T) *fixture {
	store := NewMemory()
	store.SetOrganisation(orgA, true)
	store.SetOrganisation(orgB, true)
	store.SetMember(orgA, ownerA, core.RoleOwner, true)
	store.SetMember(orgA, analystA, core.RoleAnalyst, true)
	store.SetMember(orgA, devA, core.RoleDeveloper, true)
	store.SetMember(orgB, ownerB, core.RoleOwner, true)
	f := &fixture{
		t: t, store: store, base: base, orgA: orgA, orgB: orgB, actorA: owner(orgA), actorB: owner(orgB),
		ownerA: ownerA, ownerB: ownerB, analystA: analystA, developerA: devA,
		audits: func(org string) []seenAudit {
			out := []seenAudit{}
			for _, record := range store.AuditTrail(org) {
				encoded, _ := json.Marshal(record.Summary)
				summary := map[string]any{}
				_ = json.Unmarshal(encoded, &summary)
				out = append(out, seenAudit{Action: record.Action, ActorID: record.ActorID, TargetID: record.TargetID, Reason: record.Reason, Summary: summary})
			}
			return out
		},
		mails:      func(recipient string) int { return len(store.Mailbox(recipient)) },
		deactivate: func(org string) { store.SetOrganisation(org, false) },
		held:       store.Holds,
		vacant: func() string {
			org := fmt.Sprintf("0e000000-0000-4000-8000-%012d", extraOrganisations.Add(1))
			store.SetOrganisation(org, true)
			store.SetDormant(org, true)
			return org
		},
		occupy: func(org string) { store.SetDormant(org, false) },
		named:  func(org string) string { return map[string]string{orgA: "Organisation A", orgB: "Organisation B"}[org] },
	}
	store.SetName(orgA, "Organisation A")
	store.SetName(orgB, "Organisation B")
	return f
}

var alertTables = []string{"alert_state", "alert_rules", "alerts", "alert_endpoints", "alert_deliveries"}

func postgresFixture(t *testing.T) *fixture {
	t.Helper()
	app, _ := coretest.New(t)
	one, two := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	analyst, developer := coretest.NewMember(t, app, one, core.RoleAnalyst), coretest.NewMember(t, app, one, core.RoleDeveloper)
	store := NewPostgres(app)
	ctx := context.Background()
	f := &fixture{
		t: t, store: store, base: time.Date(2090, 1, 1, 10, 0, 0, 0, time.UTC), app: app, orgA: one.OrgID, orgB: two.OrgID,
		actorA: &core.Actor{Kind: "user", UserID: one.UserID, OrgID: one.OrgID, Role: core.RoleOwner},
		actorB: &core.Actor{Kind: "user", UserID: two.UserID, OrgID: two.OrgID, Role: core.RoleOwner},
		ownerA: one.Email, ownerB: two.Email, analystA: analyst.Email, developerA: developer.Email,
	}
	f.audits = func(org string) []seenAudit {
		out := []seenAudit{}
		err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, "SELECT action, actor_id, target_id, reason, summary::text FROM waf.audit_log WHERE action LIKE 'alert.%' ORDER BY id")
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				item, text := seenAudit{Summary: map[string]any{}}, ""
				if err := rows.Scan(&item.Action, &item.ActorID, &item.TargetID, &item.Reason, &text); err != nil {
					return err
				}
				if err := json.Unmarshal([]byte(text), &item.Summary); err != nil {
					return err
				}
				out = append(out, item)
			}
			return rows.Err()
		})
		if err != nil {
			t.Fatalf("audit records could not be read: %v", err)
		}
		return out
	}
	f.mails = func(recipient string) int {
		total := 0
		err := app.System(ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM waf.mail_list($1, 100) WHERE kind = 'alert'", recipient).Scan(&total)
		})
		if err != nil {
			t.Fatalf("mailbox could not be read: %v", err)
		}
		return total
	}
	f.deactivate = func(org string) {
		err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE waf.organizations SET status = 'deleted', deleted_at = now() WHERE id = $1", org)
			return err
		})
		if err != nil {
			t.Fatalf("organisation could not be marked as deleted: %v", err)
		}
	}
	f.held = func(org string) int {
		total := 0
		err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			for _, table := range alertTables {
				count := 0
				if err := tx.QueryRow(ctx, "SELECT count(*) FROM waf."+table).Scan(&count); err != nil {
					return err
				}
				total += count
			}
			return nil
		})
		if err != nil {
			t.Fatalf("rows could not be counted: %v", err)
		}
		return total
	}
	tenants := map[string]coretest.Tenant{one.OrgID: one, two.OrgID: two}
	f.vacant = func() string {
		tenant := coretest.NewTenant(t, app)
		tenants[tenant.OrgID] = tenant
		return tenant.OrgID
	}
	f.occupy = func(org string) { coretest.NewSite(t, app, tenants[org], "shop.example.com") }
	f.named = func(org string) string {
		name := ""
		if err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT name FROM waf.organizations WHERE id = $1", org).Scan(&name)
		}); err != nil {
			t.Fatalf("organisation name could not be read: %v", err)
		}
		return name
	}
	if _, err := store.ClaimDelivery(ctx, f.base.Add(200*365*24*time.Hour), time.Second, ClaimLimits{PerOrg: 1, PerOrgTarget: 1, PerTarget: 1, MaxAttempts: 1}); err != nil {
		t.Fatalf("leftover deliveries could not be closed: %v", err)
	}
	return f
}

func fan() FanOut {
	return FanOut{QueuePerEndpoint: 50, MailPerHour: 30, MailRecipients: 20, MailRoles: []string{core.RoleOwner, core.RoleAdmin, core.RoleAnalyst}, Deadline: 30 * time.Minute}
}

func slotOf(at time.Time) int64 {
	return at.Unix() / 60
}

func (f *fixture) rules(org string) []Rule {
	f.t.Helper()
	found, err := f.store.Rules(context.Background(), org, f.base)
	if err != nil {
		f.t.Fatalf("rules could not be read: %v", err)
	}
	return found
}

func (f *fixture) ruleOf(org, kind string) Rule {
	f.t.Helper()
	for _, rule := range f.rules(org) {
		if rule.Kind == kind {
			return rule
		}
	}
	f.t.Fatalf("no rule of kind %s", kind)
	return Rule{}
}

func digestOf(org, address string) []byte {
	sum := sha256.Sum256([]byte("store suite stand-in\x00" + org + "\x00" + address))
	return sum[:]
}

func (f *fixture) hook(org, address string, enabled bool) Endpoint {
	f.t.Helper()
	id := ids.NewAt("whk_", f.base)
	entry, by := AuditEntry{}, ""
	if actor := map[string]*core.Actor{f.orgA: f.actorA, f.orgB: f.actorB}[org]; actor != nil {
		entry, by = AuditEntry{Actor: actor, Action: "alert.webhook_create", TargetType: "alert_webhook", TargetID: id, Summary: map[string]any{"target": targetOf(address)}}, actor.UserID
	}
	created, err := f.store.CreateEndpoint(context.Background(), org, Endpoint{
		ID: id, Org: org, Kind: ChannelWebhook, Target: targetOf(address), SealedURL: []byte("sealed address of " + id), URLDigest: digestOf(org, address), Enabled: enabled,
		Sealed: []byte("sealed value of " + id), SecretVersion: 1, CreatedAt: f.base, UpdatedAt: f.base, UpdatedBy: by,
	}, 5, entry)
	if err != nil {
		f.t.Fatalf("endpoint could not be created: %v", err)
	}
	return created
}

func (f *fixture) fresh(org string, rule Rule, key string, at time.Time) Alert {
	return Alert{
		ID: ids.NewAt("alt_", at), Org: org, RuleID: rule.ID, Kind: rule.Kind, Severity: rule.Severity, Key: key, State: StateFiring,
		Numbers: map[string]float64{"refusals": 60}, Codes: map[string]string{"reason": "POLICY_BLOCK"}, Occurrences: 1, Notices: 1,
		FirstSeen: at, LastSeen: at, OpenedAt: at, NotifiedAt: at,
	}
}

func notice(alert Alert, event string, sequence int, via ...string) Notice {
	return Notice{
		AlertID: alert.ID, RuleID: alert.RuleID, Event: event, Sequence: sequence, Channels: via,
		Body: []byte(`{"alert":"` + alert.ID + `","sequence":` + strconv.Itoa(sequence) + `}`), MailSubject: "alert " + event, MailBody: "alert " + alert.ID,
	}
}

func (f *fixture) raise(org string, at time.Time, via []string, keys ...string) ([]Alert, Outcome) {
	f.t.Helper()
	opened := []Alert{}
	outcome, err := f.store.Evaluate(context.Background(), Round{Org: org, Slot: slotOf(at), At: at, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		var rule Rule
		for _, candidate := range snapshot.Rules {
			if candidate.Kind == KindRefusalSeries {
				rule = candidate
			}
		}
		changes := Changes{}
		for _, key := range keys {
			alert := f.fresh(org, rule, key, at)
			opened = append(opened, alert)
			changes.Opened = append(changes.Opened, alert)
			changes.Notices = append(changes.Notices, notice(alert, EventFiring, 1, via...))
		}
		return changes, nil
	})
	if err != nil || !outcome.Applied {
		f.t.Fatalf("evaluation was not applied: %+v %v", outcome, err)
	}
	return opened, outcome
}

func (f *fixture) listed(org string, filter AlertFilter) []Alert {
	f.t.Helper()
	if filter.Limit == 0 {
		filter.Limit = 100
	}
	found, err := f.store.Alerts(context.Background(), org, filter)
	if err != nil {
		f.t.Fatalf("alerts could not be read: %v", err)
	}
	return found
}

func (f *fixture) log(org string, filter DeliveryFilter) []Delivery {
	f.t.Helper()
	if filter.Limit == 0 {
		filter.Limit = 200
	}
	found, err := f.store.Deliveries(context.Background(), org, filter)
	if err != nil {
		f.t.Fatalf("delivery log could not be read: %v", err)
	}
	return found
}

func (f *fixture) claim(at time.Time, limits ClaimLimits) *Job {
	f.t.Helper()
	job, err := f.store.ClaimDelivery(context.Background(), at, time.Minute, limits)
	if err != nil {
		f.t.Fatalf("claim failed: %v", err)
	}
	return job
}

var wide = ClaimLimits{PerOrg: 100, PerOrgTarget: 100, PerTarget: 100, MaxAttempts: 5}

func targetOf(address string) string {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" {
		return "hooks.example.com:443"
	}
	if parsed.Port() == "" {
		return parsed.Hostname() + ":443"
	}
	return parsed.Host
}

func suiteRules(t *testing.T, f *fixture) {
	ctx := context.Background()
	if held := f.held(f.orgA); held != 0 {
		t.Fatalf("a new organisation holds %d rows before its first use", held)
	}
	first := f.rules(f.orgA)
	if len(first) != len(DefaultRules(f.base)) || len(first) < 11 {
		t.Fatalf("the defaults should be stored on first read, got %d rules", len(first))
	}
	again := f.rules(f.orgA)
	other := f.rules(f.orgB)
	identifiers := map[string]bool{}
	for index, rule := range first {
		identifiers[rule.ID] = true
		if again[index].ID != rule.ID || rule.Org != f.orgA || !rule.Default || rule.Revision != 1 || !rule.CreatedAt.Equal(f.base) {
			t.Fatalf("defaults should be stored once and keep their order: %+v", rule)
		}
	}
	for _, rule := range other {
		if identifiers[rule.ID] || rule.Org != f.orgB {
			t.Fatalf("each organisation should own its copies of the defaults: %+v", rule)
		}
	}
	id := ids.NewAt("rul_", f.base)
	draft := Rule{
		ID: id, Kind: KindUsageGap, Enabled: true, Severity: SeverityWarning, Thresholds: map[string]float64{"minutes": 45}, CooldownSeconds: 1200, ResolveAfter: 4,
		Channels: []string{ChannelInApp, ChannelEmail}, CreatedAt: f.base, UpdatedAt: f.base, UpdatedBy: f.actorA.UserID,
	}
	entry := AuditEntry{Actor: f.actorA, Action: "alert.rule_create", TargetType: "alert_rule", TargetID: id, Summary: map[string]any{"kind": KindUsageGap}}
	created, err := f.store.CreateRule(ctx, f.orgA, draft, len(first)+1, entry)
	if err != nil || created.ID != id || created.Org != f.orgA || created.Revision != 1 || created.Default || created.Thresholds["minutes"] != 45 || len(created.Channels) != 2 || created.ResolveAfter != 4 {
		t.Fatalf("a created rule should be stored as given: %+v %v", created, err)
	}
	draft.ID = ids.NewAt("rul_", f.base)
	if _, err := f.store.CreateRule(ctx, f.orgA, draft, len(first)+1, entry); !errors.Is(err, ErrLimit) {
		t.Fatalf("a rule above the bound should be refused, got %v", err)
	}
	if _, err := f.store.CreateRule(ctx, f.orgB, draft, len(first)+1, AuditEntry{}); err != nil {
		t.Fatalf("the bound is per organisation: %v", err)
	}
	later := f.base.Add(time.Hour)
	changed, err := f.store.UpdateRule(ctx, f.orgA, id, func(current Rule) (Rule, AuditEntry, error) {
		if current.ID != id || current.Thresholds["minutes"] != 45 || current.Revision != 1 {
			t.Errorf("the change should start from the stored rule: %+v", current)
		}
		current.Enabled, current.Severity, current.Thresholds, current.Channels = false, SeverityCritical, map[string]float64{"minutes": 90}, []string{ChannelWebhook}
		current.UpdatedAt = later
		return current, AuditEntry{Actor: f.actorA, Action: "alert.rule_update", TargetType: "alert_rule", TargetID: id, Summary: map[string]any{"enabled": false}}, nil
	})
	if err != nil || changed.Revision != 2 || changed.Enabled || changed.Severity != SeverityCritical || changed.Thresholds["minutes"] != 90 {
		t.Fatalf("a change should be stored with the next revision: %+v %v", changed, err)
	}
	stored := Rule{}
	for _, rule := range f.rules(f.orgA) {
		if rule.ID == id {
			stored = rule
		}
	}
	if stored.Revision != 2 || stored.Enabled || len(stored.Channels) != 1 || stored.Channels[0] != ChannelWebhook || !stored.UpdatedAt.Equal(later) || !stored.CreatedAt.Equal(f.base) {
		t.Fatalf("the stored rule should carry the change: %+v", stored)
	}
	failure := errors.New("change was refused by its caller")
	if _, err := f.store.UpdateRule(ctx, f.orgA, id, func(current Rule) (Rule, AuditEntry, error) {
		current.Enabled = true
		return current, AuditEntry{}, failure
	}); !errors.Is(err, failure) {
		t.Fatalf("a refused change should pass its error on: %v", err)
	}
	if _, err := f.store.UpdateRule(ctx, f.orgB, id, func(current Rule) (Rule, AuditEntry, error) { return current, AuditEntry{}, nil }); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a rule of another organisation should be unknown: %v", err)
	}
	if err := f.store.DeleteRule(ctx, f.orgB, id, AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a rule of another organisation cannot be removed: %v", err)
	}
	if err := f.store.DeleteRule(ctx, f.orgA, id, AuditEntry{Actor: f.actorA, Action: "alert.rule_delete", TargetType: "alert_rule", TargetID: id}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.DeleteRule(ctx, f.orgA, id, AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a removed rule should be unknown: %v", err)
	}
	if got := len(f.rules(f.orgA)); got != len(first) {
		t.Fatalf("after the removal the defaults remain, got %d rules", got)
	}
	trail := f.audits(f.orgA)
	if len(trail) != 3 || trail[0].Action != "alert.rule_create" || trail[1].Action != "alert.rule_update" || trail[2].Action != "alert.rule_delete" || trail[0].ActorID != f.actorA.UserID || trail[0].Summary["kind"] != KindUsageGap {
		t.Fatalf("each stored change should be audited once: %+v", trail)
	}
	if len(f.audits(f.orgB)) != 0 {
		t.Fatalf("an empty audit entry must not be recorded: %+v", f.audits(f.orgB))
	}
	unknown := "0c000000-0000-4000-8000-00000000000c"
	if found, err := f.store.Rules(ctx, unknown, f.base); err != nil || len(found) != 0 {
		t.Fatalf("an unknown organisation has no rules: %+v %v", found, err)
	}
	draft.ID = ids.NewAt("rul_", f.base)
	if _, err := f.store.CreateRule(ctx, unknown, draft, 100, AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a rule for an unknown organisation should be refused: %v", err)
	}
}

func suiteEvaluate(t *testing.T, f *fixture) {
	ctx := context.Background()
	at := f.base
	calls := 0
	var first Alert
	outcome, err := f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slotOf(at), At: at, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		calls++
		if len(snapshot.Rules) < 11 || len(snapshot.Open) != 0 {
			t.Errorf("the first evaluation should see the default rules and no alerts: %d rules %d alerts", len(snapshot.Rules), len(snapshot.Open))
		}
		var rule Rule
		for _, candidate := range snapshot.Rules {
			if candidate.Kind == KindRefusalSeries {
				rule = candidate
			}
		}
		first = f.fresh(f.orgA, rule, "refusal_series:checkout", at)
		first.SiteID, first.AgentID = siteA, agentOne
		return Changes{Opened: []Alert{first}}, nil
	})
	if err != nil || !outcome.Applied || calls != 1 {
		t.Fatalf("the first evaluation of a slot should be applied: %+v %v", outcome, err)
	}
	for _, slot := range []int64{slotOf(at), slotOf(at) - 1} {
		outcome, err = f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slot, At: at, FanOut: fan()}, func(Snapshot) (Changes, error) {
			calls++
			return Changes{}, nil
		})
		if err != nil || outcome.Applied || calls != 1 {
			t.Fatalf("slot %d was already evaluated and must not be applied again: %+v %v", slot, outcome, err)
		}
	}
	stored, err := f.store.Alert(ctx, f.orgA, first.ID)
	if err != nil || stored.Key != first.Key || stored.State != StateFiring || stored.Occurrences != 1 || stored.Numbers["refusals"] != 60 || stored.Codes["reason"] != "POLICY_BLOCK" ||
		stored.SiteID != siteA || stored.AgentID != agentOne || !stored.OpenedAt.Equal(at) || !stored.NotifiedAt.Equal(at) || stored.Notices != 1 || !stored.ResolvedAt.IsZero() || !stored.MutedUntil.IsZero() {
		t.Fatalf("an opened alert should be stored field by field: %+v %v", stored, err)
	}
	next := at.Add(time.Minute)
	outcome, err = f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slotOf(next), At: next, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		if len(snapshot.Open) != 1 || snapshot.Open[0].ID != first.ID || snapshot.Open[0].Numbers["refusals"] != 60 {
			t.Errorf("the next evaluation should see the open alert: %+v", snapshot.Open)
		}
		merged := snapshot.Open[0]
		merged.Occurrences, merged.LastSeen, merged.Numbers, merged.Misses, merged.Severity = 2, next, map[string]float64{"refusals": 75}, 1, SeverityWarning
		return Changes{Updated: []Alert{merged}}, nil
	})
	if err != nil || !outcome.Applied {
		t.Fatalf("a later slot should be applied: %+v %v", outcome, err)
	}
	stored, _ = f.store.Alert(ctx, f.orgA, first.ID)
	if stored.Occurrences != 2 || stored.Numbers["refusals"] != 75 || !stored.LastSeen.Equal(next) || stored.Misses != 1 || stored.Severity != SeverityWarning || !stored.FirstSeen.Equal(at) {
		t.Fatalf("an updated alert should be stored: %+v", stored)
	}
	failure := errors.New("sources could not be combined")
	third := next.Add(time.Minute)
	if _, err := f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slotOf(third), At: third, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		broken := snapshot.Open[0]
		broken.Occurrences = 99
		return Changes{Updated: []Alert{broken}}, failure
	}); !errors.Is(err, failure) {
		t.Fatalf("a failed decision should pass its error on: %v", err)
	}
	outcome, err = f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slotOf(third), At: third, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		if snapshot.Open[0].Occurrences != 2 {
			t.Errorf("a failed decision must leave nothing behind: %+v", snapshot.Open[0])
		}
		closed := snapshot.Open[0]
		closed.State, closed.Resolution, closed.ResolvedAt = StateResolved, ResolutionRecovered, third
		return Changes{Updated: []Alert{closed}}, nil
	})
	if err != nil || !outcome.Applied {
		t.Fatalf("the slot of a failed decision should still be available: %+v %v", outcome, err)
	}
	fourth := third.Add(time.Minute)
	reopened, _ := f.raise(f.orgA, fourth, nil, "refusal_series:checkout")
	found := f.listed(f.orgA, AlertFilter{})
	if len(found) != 2 || found[0].ID != reopened[0].ID || found[1].ID != first.ID || found[1].State != StateResolved || !found[1].ResolvedAt.Equal(third) || found[1].Resolution != ResolutionRecovered {
		t.Fatalf("a resolved alert should leave the open set and its key should be free for a new alert: %+v", found)
	}
	fifth := fourth.Add(time.Minute)
	refusals := f.ruleOf(f.orgA, KindRefusalSeries)
	_, err = f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slotOf(fifth), At: fifth, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		if len(snapshot.Open) != 1 || snapshot.Open[0].ID != reopened[0].ID {
			t.Errorf("only firing alerts belong to the open set: %+v", snapshot.Open)
		}
		twin := f.fresh(f.orgA, refusals, "refusal_series:checkout", fifth)
		return Changes{Opened: []Alert{twin}}, nil
	})
	if err == nil {
		t.Fatal("a second firing alert for the same rule and key must be refused by the store")
	}
	if got := len(f.listed(f.orgA, AlertFilter{State: StateFiring})); got != 1 {
		t.Fatalf("one firing alert per rule and key, got %d", got)
	}
	unknown := "0c000000-0000-4000-8000-00000000000c"
	outcome, err = f.store.Evaluate(ctx, Round{Org: unknown, Slot: slotOf(at), At: at, FanOut: fan()}, func(Snapshot) (Changes, error) {
		t.Error("an unknown organisation must not be evaluated")
		return Changes{}, nil
	})
	if err != nil || outcome.Applied {
		t.Fatalf("an unknown organisation should be skipped: %+v %v", outcome, err)
	}
}

func suiteEvaluateConcurrently(t *testing.T, f *fixture) {
	ctx := context.Background()
	f.hook(f.orgA, "https://hooks.example.com/a", true)
	for round := 0; round < 12; round++ {
		at := f.base.Add(time.Duration(round) * time.Minute)
		var applied atomic.Int64
		var group sync.WaitGroup
		for worker := 0; worker < 8; worker++ {
			group.Add(1)
			go func() {
				defer group.Done()
				outcome, err := f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slotOf(at), At: at, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
					changes := Changes{}
					if len(snapshot.Open) == 0 {
						var rule Rule
						for _, candidate := range snapshot.Rules {
							if candidate.Kind == KindRefusalSeries {
								rule = candidate
							}
						}
						alert := f.fresh(f.orgA, rule, "refusal_series:checkout", at)
						changes.Opened = []Alert{alert}
						changes.Notices = []Notice{notice(alert, EventFiring, 1, ChannelWebhook, ChannelEmail)}
						return changes, nil
					}
					merged := snapshot.Open[0]
					merged.Occurrences++
					merged.Notices++
					changes.Updated = []Alert{merged}
					changes.Notices = []Notice{notice(merged, EventFiring, merged.Notices, ChannelWebhook, ChannelEmail)}
					return changes, nil
				})
				if err != nil {
					t.Errorf("concurrent evaluation failed: %v", err)
				}
				if outcome.Applied {
					applied.Add(1)
				}
			}()
		}
		group.Wait()
		if applied.Load() != 1 {
			t.Fatalf("round %d: exactly one of eight evaluators may apply a slot, %d did", round, applied.Load())
		}
	}
	found := f.listed(f.orgA, AlertFilter{})
	if len(found) != 1 || found[0].Occurrences != 12 {
		t.Fatalf("twelve slots should produce one alert counted twelve times: %+v", found)
	}
	if queued := f.log(f.orgA, DeliveryFilter{Channel: ChannelWebhook}); len(queued) != 12 {
		t.Fatalf("twelve notices should queue twelve deliveries, got %d", len(queued))
	}
	if got := f.mails(f.ownerA); got != 12 {
		t.Fatalf("twelve notices should write twelve messages to the owner, got %d", got)
	}
}

func suiteFanOut(t *testing.T, f *fixture) {
	one := f.hook(f.orgA, "https://hooks.example.com/one", true)
	two := f.hook(f.orgA, "https://hooks.example.com/two", true)
	off := f.hook(f.orgA, "https://hooks.example.com/off", false)
	other := f.hook(f.orgB, "https://hooks.example.com/one", true)
	alerts, outcome := f.raise(f.orgA, f.base, []string{ChannelInApp, ChannelWebhook, ChannelEmail}, "refusal_series:checkout")
	if outcome.Queued != 2 || outcome.Dropped != 0 || outcome.Mailed != 1 || outcome.MailDropped != 0 {
		t.Fatalf("one notice should queue one delivery per enabled endpoint and one message: %+v", outcome)
	}
	hooks := f.log(f.orgA, DeliveryFilter{Channel: ChannelWebhook})
	targets := map[string]bool{}
	for _, item := range hooks {
		targets[item.EndpointID] = true
		if item.State != DeliveryQueued || item.AlertID != alerts[0].ID || item.RuleID != alerts[0].RuleID || item.Event != EventFiring || item.Sequence != 1 || item.Attempts != 0 ||
			!item.CreatedAt.Equal(f.base) || !item.NextAttemptAt.Equal(f.base) || !item.ExpiresAt.Equal(f.base.Add(30*time.Minute)) || item.Org != f.orgA {
			t.Fatalf("a queued delivery should describe its notice: %+v", item)
		}
	}
	if len(hooks) != 2 || !targets[one.ID] || !targets[two.ID] || targets[off.ID] || targets[other.ID] {
		t.Fatalf("only the enabled endpoints of the organisation are targets: %v", targets)
	}
	mail := f.log(f.orgA, DeliveryFilter{Channel: ChannelEmail})
	if len(mail) != 1 || mail[0].State != DeliveryDelivered || mail[0].Recipients != 2 || mail[0].EndpointID != "" || mail[0].Attempts != 1 || !mail[0].FinishedAt.Equal(f.base) {
		t.Fatalf("the message should be logged as delivered to owner and analyst: %+v", mail)
	}
	if f.mails(f.ownerA) != 1 || f.mails(f.analystA) != 1 || f.mails(f.developerA) != 0 || f.mails(f.ownerB) != 0 {
		t.Fatalf("messages should reach the roles named by the evaluation only: owner %d analyst %d developer %d other %d", f.mails(f.ownerA), f.mails(f.analystA), f.mails(f.developerA), f.mails(f.ownerB))
	}
	if got := len(f.log(f.orgB, DeliveryFilter{})); got != 0 {
		t.Fatalf("another organisation must not see or receive deliveries, got %d", got)
	}
	second := f.base.Add(time.Minute)
	_, outcome = f.raise(f.orgA, second, []string{ChannelInApp}, "refusal_series:login")
	if outcome.Queued+outcome.Mailed+outcome.Dropped+outcome.MailDropped != 0 || len(f.log(f.orgA, DeliveryFilter{})) != 3 {
		t.Fatalf("a notice for the alert list only must not create deliveries: %+v", outcome)
	}
	tight := fan()
	tight.QueuePerEndpoint, tight.MailPerHour = 2, 2
	third := second.Add(time.Minute)
	refusals := f.ruleOf(f.orgA, KindRefusalSeries)
	result, err := f.store.Evaluate(context.Background(), Round{Org: f.orgA, Slot: slotOf(third), At: third, FanOut: tight}, func(snapshot Snapshot) (Changes, error) {
		changes := Changes{}
		for _, key := range []string{"refusal_series:a", "refusal_series:b", "refusal_series:c"} {
			alert := f.fresh(f.orgA, refusals, key, third)
			changes.Opened = append(changes.Opened, alert)
			changes.Notices = append(changes.Notices, notice(alert, EventFiring, 1, ChannelWebhook, ChannelEmail))
		}
		return changes, nil
	})
	if err != nil || result.Queued != 2 || result.Dropped != 4 || result.Mailed != 1 || result.MailDropped != 2 {
		t.Fatalf("with one delivery already queued per endpoint and one message already sent, the bounds of two leave room for one more each: %+v %v", result, err)
	}
	dropped := f.log(f.orgA, DeliveryFilter{State: DeliveryDropped})
	reasons := map[string]int{}
	for _, item := range dropped {
		reasons[item.Channel+":"+item.ErrorClass]++
		if item.FinishedAt.IsZero() || item.Attempts != 0 {
			t.Fatalf("a dropped delivery is finished without an attempt: %+v", item)
		}
	}
	if reasons[ChannelWebhook+":"+ErrorQueueFull] != 4 || reasons[ChannelEmail+":"+ErrorMailRate] != 2 {
		t.Fatalf("drops should be logged with their reason: %v", reasons)
	}
	if f.mails(f.ownerA) != 2 {
		t.Fatalf("a dropped message must not be written, the owner holds %d", f.mails(f.ownerA))
	}
	later := third.Add(2 * time.Hour)
	_, outcome = f.raise(f.orgA, later, []string{ChannelEmail}, "refusal_series:late")
	if outcome.Mailed != 1 || outcome.MailDropped != 0 {
		t.Fatalf("the message bound counts the last hour only: %+v", outcome)
	}
}

func suiteAlerts(t *testing.T, f *fixture) {
	ctx := context.Background()
	opened, _ := f.raise(f.orgA, f.base, nil, "refusal_series:a", "refusal_series:b", "refusal_series:c", "refusal_series:d", "refusal_series:e")
	foreign, _ := f.raise(f.orgB, f.base, nil, "refusal_series:a")
	next := f.base.Add(time.Minute)
	_, err := f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slotOf(next), At: next, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		changes := Changes{}
		for _, alert := range snapshot.Open {
			switch alert.Key {
			case "refusal_series:e":
				alert.State, alert.Resolution, alert.ResolvedAt = StateResolved, ResolutionRecovered, next
			case "refusal_series:d":
				alert.Severity, alert.SiteID = SeverityInfo, siteB
			default:
				alert.SiteID = siteA
			}
			changes.Updated = append(changes.Updated, alert)
		}
		return changes, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]string{}
	for _, alert := range opened {
		byKey[alert.Key] = alert.ID
	}
	until := next.Add(time.Hour)
	muted, err := f.store.SetMute(ctx, f.orgA, byKey["refusal_series:b"], Mute{Until: until, Reason: "planned work", By: f.actorA.UserID},
		AuditEntry{Actor: f.actorA, Action: "alert.mute", TargetType: "alert", TargetID: byKey["refusal_series:b"], Reason: "planned work", Summary: map[string]any{"until": until.Format(time.RFC3339)}})
	if err != nil || !muted.MutedUntil.Equal(until) || muted.MuteReason != "planned work" || muted.MutedBy != f.actorA.UserID || muted.State != StateFiring {
		t.Fatalf("mute should be stored on the alert: %+v %v", muted, err)
	}
	all := f.listed(f.orgA, AlertFilter{})
	if len(all) != 5 {
		t.Fatalf("five alerts were expected, got %d", len(all))
	}
	for index := 1; index < len(all); index++ {
		if all[index-1].Key < all[index].Key {
			t.Fatalf("alerts should be listed newest first: %s before %s", all[index-1].Key, all[index].Key)
		}
	}
	counts := []struct {
		filter AlertFilter
		want   int
	}{
		{AlertFilter{State: StateFiring}, 4}, {AlertFilter{State: StateResolved}, 1},
		{AlertFilter{State: StateFiring, Muted: 1, At: next}, 1}, {AlertFilter{State: StateFiring, Muted: -1, At: next}, 3},
		{AlertFilter{State: StateFiring, Muted: 1, At: until}, 0}, {AlertFilter{State: StateFiring, Muted: -1, At: until}, 4},
		{AlertFilter{Kind: KindRefusalSeries}, 5}, {AlertFilter{Kind: KindUsageGap}, 0},
		{AlertFilter{Severity: SeverityInfo}, 1}, {AlertFilter{Severity: SeverityCritical}, 4},
		{AlertFilter{SiteID: siteA}, 3}, {AlertFilter{SiteID: siteB}, 1},
		{AlertFilter{RuleID: opened[0].RuleID}, 5}, {AlertFilter{RuleID: foreign[0].RuleID}, 0},
		{AlertFilter{Limit: 2}, 2}, {AlertFilter{After: all[1].ID}, 3}, {AlertFilter{After: all[4].ID}, 0},
		{AlertFilter{After: foreign[0].ID}, 0}, {AlertFilter{After: "alt_0000000000000000000000000Z"}, 0},
		{AlertFilter{State: StateFiring, SiteID: siteA, Limit: 2, After: all[2].ID}, 2},
	}
	for index, tc := range counts {
		if got := len(f.listed(f.orgA, tc.filter)); got != tc.want {
			t.Fatalf("filter %d %+v should match %d alerts, got %d", index, tc.filter, tc.want, got)
		}
	}
	if _, err := f.store.Alert(ctx, f.orgA, foreign[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an alert of another organisation should be unknown: %v", err)
	}
	if _, err := f.store.SetMute(ctx, f.orgA, foreign[0].ID, Mute{Until: until}, AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an alert of another organisation cannot be muted: %v", err)
	}
	if _, err := f.store.SetMute(ctx, f.orgA, byKey["refusal_series:e"], Mute{Until: until}, AuditEntry{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a resolved alert cannot be muted: %v", err)
	}
	lifted, err := f.store.SetMute(ctx, f.orgA, byKey["refusal_series:b"], Mute{By: f.actorA.UserID}, AuditEntry{Actor: f.actorA, Action: "alert.unmute", TargetType: "alert", TargetID: byKey["refusal_series:b"]})
	if err != nil || !lifted.MutedUntil.IsZero() || lifted.MuteReason != "" || lifted.MutedBy != "" {
		t.Fatalf("an empty mute should lift the mute: %+v %v", lifted, err)
	}
	trail := f.audits(f.orgA)
	if len(trail) != 2 || trail[0].Action != "alert.mute" || trail[0].Reason != "planned work" || trail[0].Summary["until"] != until.Format(time.RFC3339) || trail[1].Action != "alert.unmute" {
		t.Fatalf("mute and unmute should be audited: %+v", trail)
	}
	if got := f.listed(f.orgB, AlertFilter{}); len(got) != 1 || got[0].ID != foreign[0].ID || !got[0].MutedUntil.IsZero() {
		t.Fatalf("the other organisation keeps its own alert untouched: %+v", got)
	}
}

func suiteEndpoints(t *testing.T, f *fixture) {
	ctx := context.Background()
	first := f.hook(f.orgA, "https://hooks.example.com/one?team=blue", true)
	second := f.hook(f.orgA, "https://hooks.example.com/two", true)
	foreign := f.hook(f.orgB, "https://hooks.example.com/one?team=blue", true)
	listed, err := f.store.Endpoints(ctx, f.orgA)
	if err != nil || len(listed) != 2 || listed[0].ID != first.ID || listed[1].ID != second.ID || listed[0].Target != "hooks.example.com:443" ||
		string(listed[0].SealedURL) != "sealed address of "+first.ID || !bytes.Equal(listed[0].URLDigest, digestOf(f.orgA, "https://hooks.example.com/one?team=blue")) ||
		string(listed[0].Sealed) != "sealed value of "+first.ID || listed[0].SecretVersion != 1 || !listed[0].Enabled || listed[0].Org != f.orgA || !listed[0].CreatedAt.Equal(f.base) {
		t.Fatalf("endpoints should be listed in the order of their creation, as stored: %+v %v", listed, err)
	}
	extra := Endpoint{
		ID: ids.NewAt("whk_", f.base), Kind: ChannelWebhook, Target: "hooks.example.com:443", SealedURL: []byte("sealed address of a third endpoint"), URLDigest: digestOf(f.orgA, "https://hooks.example.com/three"),
		Enabled: true, Sealed: []byte("sealed value of a third endpoint"), SecretVersion: 1, CreatedAt: f.base, UpdatedAt: f.base,
	}
	if _, err := f.store.CreateEndpoint(ctx, f.orgA, extra, 2, AuditEntry{}); !errors.Is(err, ErrLimit) {
		t.Fatalf("an endpoint above the bound should be refused: %v", err)
	}
	twin := extra
	twin.URLDigest = digestOf(f.orgA, "https://hooks.example.com/two")
	if _, err := f.store.CreateEndpoint(ctx, f.orgA, twin, 5, AuditEntry{Actor: f.actorA, Action: "alert.webhook_create", TargetType: "alert_webhook", TargetID: twin.ID}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("a second endpoint with the digest of an existing address should be refused: %v", err)
	}
	if _, err := f.store.UpdateEndpoint(ctx, f.orgA, second.ID, f.base, func(current Endpoint) (Endpoint, AuditEntry, error) {
		current.URLDigest, current.SealedURL = first.URLDigest, []byte("sealed address moved onto the first")
		return current, AuditEntry{Actor: f.actorA, Action: "alert.webhook_update", TargetType: "alert_webhook", TargetID: second.ID}, nil
	}); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("an endpoint cannot be moved onto the address of another endpoint: %v", err)
	}
	if kept, err := f.store.Endpoint(ctx, f.orgA, second.ID); err != nil || !bytes.Equal(kept.URLDigest, second.URLDigest) || string(kept.SealedURL) != string(second.SealedURL) {
		t.Fatalf("a refused move must leave the endpoint as it was: %+v %v", kept, err)
	}
	for _, broken := range []func(*Endpoint){
		func(e *Endpoint) { e.URLDigest = []byte("short") },
		func(e *Endpoint) { e.SealedURL = nil },
		func(e *Endpoint) { e.Target = "" },
	} {
		invalid := extra
		broken(&invalid)
		if _, err := f.store.CreateEndpoint(ctx, f.orgA, invalid, 5, AuditEntry{}); err == nil {
			t.Fatalf("an endpoint without target, sealed address or a digest of 32 bytes must be refused: %+v", invalid)
		}
	}
	if !bytes.Equal(foreign.URLDigest, digestOf(f.orgB, "https://hooks.example.com/one?team=blue")) || len(f.audits(f.orgA)) != 2 {
		t.Fatalf("the same address in another organisation is allowed and refused changes are not audited: %d audit records", len(f.audits(f.orgA)))
	}
	if _, err := f.store.Endpoint(ctx, f.orgA, foreign.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an endpoint of another organisation should be unknown: %v", err)
	}
	if _, err := f.store.UpdateEndpoint(ctx, f.orgA, foreign.ID, f.base, func(current Endpoint) (Endpoint, AuditEntry, error) { return current, AuditEntry{}, nil }); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an endpoint of another organisation cannot be changed: %v", err)
	}
	if err := f.store.DeleteEndpoint(ctx, f.orgA, foreign.ID, AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an endpoint of another organisation cannot be removed: %v", err)
	}
	f.raise(f.orgA, f.base, []string{ChannelWebhook}, "refusal_series:a", "refusal_series:b")
	f.raise(f.orgB, f.base, []string{ChannelWebhook}, "refusal_series:a")
	later := f.base.Add(time.Hour)
	changed, err := f.store.UpdateEndpoint(ctx, f.orgA, first.ID, later, func(current Endpoint) (Endpoint, AuditEntry, error) {
		current.Enabled, current.Sealed, current.SecretVersion, current.UpdatedAt = false, []byte("sealed value after rotation"), 2, later
		current.Target, current.SealedURL, current.URLDigest = "collector.example.net:8443", []byte("sealed address after the move"), digestOf(f.orgA, "https://collector.example.net:8443/in")
		return current, AuditEntry{Actor: f.actorA, Action: "alert.webhook_update", TargetType: "alert_webhook", TargetID: first.ID, Summary: map[string]any{"enabled": false}}, nil
	})
	if err != nil || changed.Enabled || changed.SecretVersion != 2 || changed.Target != "collector.example.net:8443" {
		t.Fatalf("a change should be stored: %+v %v", changed, err)
	}
	stored, err := f.store.Endpoint(ctx, f.orgA, first.ID)
	if err != nil || stored.Enabled || string(stored.Sealed) != "sealed value after rotation" || !stored.UpdatedAt.Equal(later) || stored.Target != "collector.example.net:8443" ||
		string(stored.SealedURL) != "sealed address after the move" || !bytes.Equal(stored.URLDigest, digestOf(f.orgA, "https://collector.example.net:8443/in")) {
		t.Fatalf("the stored endpoint should carry the change: %+v %v", stored, err)
	}
	if _, err := f.store.UpdateEndpoint(ctx, f.orgA, first.ID, later, func(current Endpoint) (Endpoint, AuditEntry, error) { return current, AuditEntry{}, nil }); err != nil {
		t.Fatalf("an endpoint may keep its own address in a change: %v", err)
	}
	states := map[string]int{}
	for _, item := range f.log(f.orgA, DeliveryFilter{EndpointID: first.ID}) {
		states[item.State+":"+item.ErrorClass]++
		if !item.FinishedAt.Equal(later) {
			t.Fatalf("deliveries of a disabled endpoint should be closed at the time of the change: %+v", item)
		}
	}
	if states[DeliveryFailed+":"+ErrorEndpointOff] != 2 || len(states) != 1 {
		t.Fatalf("queued deliveries of a disabled endpoint should be closed: %v", states)
	}
	if left := f.log(f.orgA, DeliveryFilter{EndpointID: second.ID, State: DeliveryQueued}); len(left) != 2 {
		t.Fatalf("deliveries of the other endpoint stay queued, got %d", len(left))
	}
	if err := f.store.DeleteEndpoint(ctx, f.orgA, second.ID, AuditEntry{Actor: f.actorA, Action: "alert.webhook_delete", TargetType: "alert_webhook", TargetID: second.ID}); err != nil {
		t.Fatal(err)
	}
	if got := len(f.log(f.orgA, DeliveryFilter{EndpointID: second.ID})); got != 0 {
		t.Fatalf("the log of a removed endpoint should be gone, %d rows remain", got)
	}
	if _, err := f.store.Endpoint(ctx, f.orgA, second.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a removed endpoint should be unknown: %v", err)
	}
	if err := f.store.DeleteEndpoint(ctx, f.orgA, second.ID, AuditEntry{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a removed endpoint cannot be removed again: %v", err)
	}
	if got := f.log(f.orgB, DeliveryFilter{EndpointID: foreign.ID}); len(got) != 1 || got[0].State != DeliveryQueued {
		t.Fatalf("the endpoint with the same address in another organisation is untouched: %+v", got)
	}
	job := f.claim(f.base.Add(time.Minute), wide)
	if job == nil || job.Delivery.Org != f.orgB || job.Target != foreign.Target || string(job.SealedURL) != "sealed address of "+foreign.ID || string(job.Sealed) != "sealed value of "+foreign.ID {
		t.Fatalf("the only claimable delivery belongs to the other organisation and carries its own endpoint: %+v", job)
	}
	trail := f.audits(f.orgA)
	actions := []string{}
	for _, record := range trail {
		actions = append(actions, record.Action)
	}
	sort.Strings(actions)
	if len(actions) != 4 || actions[0] != "alert.webhook_create" || actions[2] != "alert.webhook_delete" || actions[3] != "alert.webhook_update" {
		t.Fatalf("endpoint changes should be audited: %v", actions)
	}
}

func inFlight(jobs []*Job) (map[string]int, map[string]int) {
	orgs, targets := map[string]int{}, map[string]int{}
	for _, job := range jobs {
		orgs[job.Delivery.Org]++
		targets[job.Delivery.EndpointID]++
	}
	return orgs, targets
}

func suiteClaim(t *testing.T, f *fixture) {
	ctx := context.Background()
	hooks := []Endpoint{f.hook(f.orgA, "https://one.example.com/in", true), f.hook(f.orgA, "https://two.example.com/in", true), f.hook(f.orgA, "https://three.example.com/in", true)}
	lone := f.hook(f.orgB, "https://one.example.com/in", true)
	f.raise(f.orgA, f.base, []string{ChannelWebhook}, "refusal_series:a", "refusal_series:b")
	f.raise(f.orgB, f.base, []string{ChannelWebhook}, "refusal_series:a", "refusal_series:b")
	limits := ClaimLimits{PerOrg: 2, PerOrgTarget: 1, PerTarget: 8, MaxAttempts: 3}
	if early := f.claim(f.base.Add(-time.Second), limits); early != nil {
		t.Fatalf("nothing is due before its time: %+v", early.Delivery)
	}
	held := []*Job{}
	for round := 0; round < 3; round++ {
		job := f.claim(f.base, limits)
		if job == nil {
			t.Fatalf("claim %d should find a delivery", round+1)
		}
		if job.Delivery.State != DeliverySending || job.Delivery.Attempts != 1 || len(job.Body) == 0 || job.Target == "" || len(job.SealedURL) == 0 || len(job.Sealed) == 0 {
			t.Fatalf("a claimed delivery should carry what the sender needs: %+v", job)
		}
		held = append(held, job)
	}
	orgs, targets := inFlight(held)
	if orgs[f.orgA] != 2 || orgs[f.orgB] != 1 || held[1].Delivery.Org == held[0].Delivery.Org {
		t.Fatalf("claims should alternate towards the organisation with fewer deliveries in flight: %v", orgs)
	}
	for target, count := range targets {
		if count != 1 {
			t.Fatalf("endpoint %s holds %d deliveries in flight", target, count)
		}
	}
	if blocked := f.claim(f.base, limits); blocked != nil {
		t.Fatalf("with two in flight for one organisation and the only endpoint of the other busy, nothing may be claimed: %+v", blocked.Delivery)
	}
	var done *Job
	for _, job := range held {
		if job.Delivery.Org == f.orgA {
			done = job
			break
		}
	}
	finished := f.base.Add(2 * time.Second)
	if err := f.store.FinishDelivery(ctx, f.orgA, done.Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", DurationMS: 120, At: finished}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.FinishDelivery(ctx, f.orgA, done.Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", At: finished}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a finished delivery cannot be finished again: %v", err)
	}
	if err := f.store.FinishDelivery(ctx, f.orgB, held[0].Delivery.ID, Attempt{State: DeliveryDelivered, At: finished}); held[0].Delivery.Org == f.orgA && !errors.Is(err, ErrConflict) && !errors.Is(err, ErrNotFound) {
		t.Fatalf("a delivery cannot be finished through another organisation: %v", err)
	}
	logged := f.log(f.orgA, DeliveryFilter{State: DeliveryDelivered})
	if len(logged) != 1 || logged[0].ID != done.Delivery.ID || logged[0].StatusClass != "2xx" || logged[0].DurationMS != 120 || !logged[0].FinishedAt.Equal(finished) || logged[0].Attempts != 1 {
		t.Fatalf("a finished delivery should be logged with status class and timing: %+v", logged)
	}
	endpoint, _ := f.store.Endpoint(ctx, f.orgA, done.Delivery.EndpointID)
	if endpoint.LastStatusClass != "2xx" || endpoint.ConsecutiveFailures != 0 || !endpoint.LastDeliveryAt.Equal(finished) {
		t.Fatalf("the endpoint should remember its last outcome: %+v", endpoint)
	}
	next := f.claim(f.base, limits)
	if next == nil || next.Delivery.Org != f.orgA {
		t.Fatalf("a freed slot should be claimable again: %+v", next)
	}
	retryAt := f.base.Add(30 * time.Second)
	if err := f.store.FinishDelivery(ctx, f.orgA, next.Delivery.ID, Attempt{State: DeliveryQueued, StatusClass: "5xx", ErrorClass: ErrorStatus, DurationMS: 40, At: finished, NextAttemptAt: retryAt}); err != nil {
		t.Fatal(err)
	}
	endpoint, _ = f.store.Endpoint(ctx, f.orgA, next.Delivery.EndpointID)
	if endpoint.ConsecutiveFailures != 1 || endpoint.LastStatusClass != "5xx" {
		t.Fatalf("a failed attempt should count against the endpoint: %+v", endpoint)
	}
	for _, job := range held {
		if job.Delivery.ID != done.Delivery.ID {
			if err := f.store.FinishDelivery(ctx, job.Delivery.Org, job.Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", At: finished}); err != nil {
				t.Fatal(err)
			}
		}
	}
	seen := map[string]int{}
	for round := 0; round < 20; round++ {
		job := f.claim(f.base.Add(10*time.Second), wide)
		if job == nil {
			break
		}
		seen[job.Delivery.ID]++
		if job.Delivery.ID == next.Delivery.ID {
			t.Fatal("a delivery that waits for its retry must not be claimed early")
		}
		if err := f.store.FinishDelivery(ctx, job.Delivery.Org, job.Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", At: finished}); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 4 {
		t.Fatalf("the four remaining deliveries that are due should each be claimed once, got %v", seen)
	}
	again := f.claim(retryAt, wide)
	if again == nil || again.Delivery.ID != next.Delivery.ID || again.Delivery.Attempts != 2 || string(again.Body) != string(next.Body) {
		t.Fatalf("a retry should be claimable at its time with the same body: %+v", again)
	}
	lost := f.claim(retryAt.Add(30*time.Second), wide)
	if lost != nil {
		t.Fatalf("a delivery whose lease still holds must not be claimed again: %+v", lost.Delivery)
	}
	reclaimed := f.claim(retryAt.Add(2*time.Minute), ClaimLimits{PerOrg: 100, PerOrgTarget: 100, PerTarget: 100, MaxAttempts: 3})
	if reclaimed == nil || reclaimed.Delivery.ID != next.Delivery.ID || reclaimed.Delivery.Attempts != 3 {
		t.Fatalf("a delivery whose lease ran out should be claimed again: %+v", reclaimed)
	}
	if gone := f.claim(retryAt.Add(5*time.Minute), ClaimLimits{PerOrg: 100, PerOrgTarget: 100, PerTarget: 100, MaxAttempts: 3}); gone != nil {
		t.Fatalf("after the last permitted attempt a lost lease must not be claimed again: %+v", gone.Delivery)
	}
	final := f.log(f.orgA, DeliveryFilter{State: DeliveryFailed})
	if len(final) != 1 || final[0].ID != next.Delivery.ID || final[0].ErrorClass != ErrorLeaseLost || final[0].Attempts != 3 || final[0].FinishedAt.IsZero() {
		t.Fatalf("a delivery that used all attempts without an answer should be closed: %+v", final)
	}
	late := f.base.Add(20 * time.Minute)
	f.raise(f.orgB, late, []string{ChannelWebhook}, "refusal_series:late")
	if expired := f.claim(late.Add(31*time.Minute), wide); expired != nil {
		t.Fatalf("a delivery past its deadline must not be claimed: %+v", expired.Delivery)
	}
	closed := f.log(f.orgB, DeliveryFilter{State: DeliveryExpired})
	if len(closed) != 1 || closed[0].ErrorClass != ErrorDeadline || closed[0].EndpointID != lone.ID || closed[0].Attempts != 0 {
		t.Fatalf("a delivery past its deadline should be closed as expired: %+v", closed)
	}
	if len(hooks) != 3 {
		t.Fatal("three endpoints were created for the first organisation")
	}
}

func suiteClaimConcurrently(t *testing.T, f *fixture) {
	ctx := context.Background()
	f.hook(f.orgA, "https://one.example.com/in", true)
	f.hook(f.orgA, "https://two.example.com/in", true)
	f.hook(f.orgB, "https://one.example.com/in", true)
	f.hook(f.orgB, "https://two.example.com/in", true)
	keys := []string{}
	for index := 0; index < 10; index++ {
		keys = append(keys, "refusal_series:k"+strconv.Itoa(index))
	}
	f.raise(f.orgA, f.base, []string{ChannelWebhook}, keys...)
	f.raise(f.orgB, f.base, []string{ChannelWebhook}, keys...)
	limits := ClaimLimits{PerOrg: 2, PerOrgTarget: 1, PerTarget: 8, MaxAttempts: 5}
	var mu sync.Mutex
	claimed := map[string]int{}
	busyOrg, busyTarget := map[string]int{}, map[string]int{}
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			idle := 0
			for idle < 200 {
				job, err := f.store.ClaimDelivery(ctx, f.base, time.Minute, limits)
				if err != nil {
					t.Errorf("claim failed: %v", err)
					return
				}
				if job == nil {
					idle++
					time.Sleep(time.Millisecond)
					continue
				}
				idle = 0
				mu.Lock()
				claimed[job.Delivery.ID]++
				busyOrg[job.Delivery.Org]++
				busyTarget[job.Delivery.EndpointID]++
				if busyOrg[job.Delivery.Org] > limits.PerOrg || busyTarget[job.Delivery.EndpointID] > limits.PerOrgTarget {
					t.Errorf("bounds were exceeded: %d in flight for the organisation, %d for the endpoint", busyOrg[job.Delivery.Org], busyTarget[job.Delivery.EndpointID])
				}
				mu.Unlock()
				time.Sleep(time.Millisecond)
				mu.Lock()
				busyOrg[job.Delivery.Org]--
				busyTarget[job.Delivery.EndpointID]--
				mu.Unlock()
				if err := f.store.FinishDelivery(ctx, job.Delivery.Org, job.Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", At: f.base}); err != nil {
					t.Errorf("finish failed: %v", err)
				}
			}
		}()
	}
	group.Wait()
	if len(claimed) != 40 {
		t.Fatalf("forty deliveries should be claimed, got %d", len(claimed))
	}
	for id, times := range claimed {
		if times != 1 {
			t.Fatalf("delivery %s was claimed %d times", id, times)
		}
	}
}

func suiteTestStart(t *testing.T, f *fixture) {
	ctx := context.Background()
	hook := f.hook(f.orgA, "https://hooks.example.com/one", false)
	foreign := f.hook(f.orgB, "https://hooks.example.com/one", true)
	start := func(org, endpoint string, at time.Time) (Job, error) {
		id := ids.NewAt("dlv_", at)
		actor := f.actorA
		if org == f.orgB {
			actor = f.actorB
		}
		return f.store.StartTest(ctx, org, endpoint, TestStart{
			Delivery:  Delivery{ID: id, Channel: ChannelWebhook, Event: EventTest, CreatedAt: at, NextAttemptAt: at, ExpiresAt: at.Add(time.Minute)},
			Body:      []byte(`{"event":"test"}`),
			PerMinute: 2, Lease: 30 * time.Second,
		}, AuditEntry{Actor: actor, Action: "alert.webhook_test", TargetType: "alert_webhook", TargetID: endpoint})
	}
	job, err := start(f.orgA, hook.ID, f.base)
	if err != nil || job.Target != hook.Target || string(job.SealedURL) != string(hook.SealedURL) || string(job.Sealed) != string(hook.Sealed) || string(job.Body) != `{"event":"test"}` ||
		job.Delivery.State != DeliverySending || job.Delivery.Attempts != 1 || job.Delivery.EndpointID != hook.ID || job.Delivery.Event != EventTest || job.Delivery.Org != f.orgA || job.Delivery.AlertID != "" {
		t.Fatalf("a test should start as one delivery in flight, also for a disabled endpoint: %+v %v", job, err)
	}
	if other := f.claim(f.base, wide); other != nil {
		t.Fatalf("a test in flight must not be claimed by the queue: %+v", other.Delivery)
	}
	if _, err := start(f.orgA, foreign.ID, f.base); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an endpoint of another organisation cannot be tested: %v", err)
	}
	if _, err := start(f.orgA, hook.ID, f.base.Add(time.Second)); err != nil {
		t.Fatalf("the second test inside the minute should start: %v", err)
	}
	if _, err := start(f.orgA, hook.ID, f.base.Add(2*time.Second)); !errors.Is(err, ErrRate) {
		t.Fatalf("the third test inside the minute should be refused: %v", err)
	}
	if _, err := start(f.orgB, foreign.ID, f.base.Add(2*time.Second)); err != nil {
		t.Fatalf("the bound is per organisation: %v", err)
	}
	if _, err := start(f.orgA, hook.ID, f.base.Add(61*time.Second)); err != nil {
		t.Fatalf("after a minute a test should start again: %v", err)
	}
	if err := f.store.FinishDelivery(ctx, f.orgA, job.Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", DurationMS: 15, At: f.base}); err != nil {
		t.Fatal(err)
	}
	if lost := f.claim(f.base.Add(10*time.Minute), wide); lost != nil {
		t.Fatalf("a test that lost its lease is never retried: %+v", lost.Delivery)
	}
	states := map[string]int{}
	for _, item := range f.log(f.orgA, DeliveryFilter{}) {
		states[item.State+":"+item.ErrorClass]++
	}
	if states[DeliveryDelivered+":"] != 1 || states[DeliveryFailed+":"+ErrorLeaseLost] != 2 || len(f.log(f.orgA, DeliveryFilter{})) != 3 {
		t.Fatalf("one finished test and two abandoned tests were expected: %v", states)
	}
	if trail := f.audits(f.orgA); len(trail) != 4 || trail[1].Action != "alert.webhook_test" {
		t.Fatalf("each started test should be audited, a refused one not: %+v", trail)
	}
}

func suitePurge(t *testing.T, f *fixture) {
	ctx := context.Background()
	hookA := f.hook(f.orgA, "https://hooks.example.com/one", true)
	f.hook(f.orgB, "https://hooks.example.com/one", true)
	alertsA, _ := f.raise(f.orgA, f.base, []string{ChannelWebhook, ChannelEmail}, "refusal_series:a", "refusal_series:b")
	f.raise(f.orgB, f.base, []string{ChannelWebhook, ChannelEmail}, "refusal_series:a")
	heldB := f.held(f.orgB)
	if f.held(f.orgA) < 10 || heldB < 10 {
		t.Fatalf("both organisations should hold rows before the removal: %d and %d", f.held(f.orgA), heldB)
	}
	rule := f.ruleOf(f.orgA, KindRefusalSeries)
	if err := f.store.DeleteRule(ctx, f.orgA, rule.ID, AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	if got := len(f.listed(f.orgA, AlertFilter{})) + len(f.log(f.orgA, DeliveryFilter{})); got != 0 {
		t.Fatalf("removing a rule should remove its alerts and their deliveries, %d rows remain", got)
	}
	if _, err := f.store.Alert(ctx, f.orgA, alertsA[0].ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an alert of a removed rule should be unknown: %v", err)
	}
	f.raise(f.orgB, f.base.Add(time.Minute), []string{ChannelWebhook}, "refusal_series:b")
	heldB = f.held(f.orgB)
	if err := f.store.Purge(ctx, f.orgA); err != nil {
		t.Fatalf("removal failed: %v", err)
	}
	if held := f.held(f.orgA); held != 0 {
		t.Fatalf("%d rows of the removed organisation remain", held)
	}
	if _, err := f.store.Endpoint(ctx, f.orgA, hookA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the sealed signing value should be gone: %v", err)
	}
	if got := f.held(f.orgB); got != heldB {
		t.Fatalf("the other organisation should keep its %d rows, it holds %d", heldB, got)
	}
	job := f.claim(f.base.Add(time.Minute), wide)
	if job == nil || job.Delivery.Org != f.orgB {
		t.Fatalf("only deliveries of the remaining organisation are claimable: %+v", job)
	}
	active, err := f.store.Organisations(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, org := range active {
		listed[org] = true
	}
	if !listed[f.orgA] || !listed[f.orgB] {
		t.Fatal("both organisations should be listed as active before one is marked as deleted")
	}
	f.deactivate(f.orgB)
	active, _ = f.store.Organisations(ctx, true)
	for _, org := range active {
		if org == f.orgB {
			t.Fatal("an organisation marked as deleted must not be listed for evaluation")
		}
	}
	outcome, err := f.store.Evaluate(ctx, Round{Org: f.orgB, Slot: slotOf(f.base.Add(time.Hour)), At: f.base.Add(time.Hour), FanOut: fan()}, func(Snapshot) (Changes, error) {
		t.Error("an organisation marked as deleted must not be evaluated")
		return Changes{}, nil
	})
	if err != nil || outcome.Applied {
		t.Fatalf("evaluation of a deleted organisation should be skipped: %+v %v", outcome, err)
	}
	removed, err := f.store.PurgeDeleted(ctx)
	if err != nil || removed < 1 {
		t.Fatalf("the sweep should remove the rows of the deleted organisation: %d %v", removed, err)
	}
	if held := f.held(f.orgB); held != 0 {
		t.Fatalf("%d rows of the deleted organisation remain after the sweep", held)
	}
	if found, err := f.store.Rules(ctx, f.orgB, f.base); err != nil || len(found) != 0 {
		t.Fatalf("a deleted organisation gets no defaults again: %+v %v", found, err)
	}
	if again := f.claim(f.base.Add(2*time.Minute), wide); again != nil {
		t.Fatalf("deliveries of a deleted organisation must not be claimable: %+v", again.Delivery)
	}
}

func suiteCleanup(t *testing.T, f *fixture) {
	ctx := context.Background()
	f.hook(f.orgA, "https://hooks.example.com/one", true)
	old, _ := f.raise(f.orgA, f.base, []string{ChannelWebhook, ChannelEmail}, "refusal_series:old", "refusal_series:stays")
	next := f.base.Add(time.Minute)
	_, err := f.store.Evaluate(ctx, Round{Org: f.orgA, Slot: slotOf(next), At: next, FanOut: fan()}, func(snapshot Snapshot) (Changes, error) {
		changes := Changes{}
		for _, alert := range snapshot.Open {
			if alert.ID == old[0].ID {
				alert.State, alert.Resolution, alert.ResolvedAt = StateResolved, ResolutionRecovered, next
				changes.Updated = append(changes.Updated, alert)
			}
		}
		return changes, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	job := f.claim(next, wide)
	if job == nil {
		t.Fatal("a delivery should be claimable")
	}
	if err := f.store.FinishDelivery(ctx, f.orgA, job.Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", At: next}); err != nil {
		t.Fatal(err)
	}
	recent := f.base.Add(40 * 24 * time.Hour)
	fresh, _ := f.raise(f.orgA, recent, []string{ChannelEmail}, "refusal_series:new")
	before := len(f.log(f.orgA, DeliveryFilter{}))
	removed, err := f.store.Cleanup(ctx, recent.Add(time.Hour), 30*24*time.Hour)
	if err != nil || removed < 1 {
		t.Fatalf("cleanup should remove old finished rows: %d %v", removed, err)
	}
	left := f.listed(f.orgA, AlertFilter{})
	keys := []string{}
	for _, alert := range left {
		keys = append(keys, alert.Key)
	}
	sort.Strings(keys)
	if len(keys) != 2 || keys[0] != "refusal_series:new" || keys[1] != "refusal_series:stays" {
		t.Fatalf("only the old resolved alert may be removed, a firing alert stays whatever its age: %v", keys)
	}
	log := f.log(f.orgA, DeliveryFilter{})
	if len(log) >= before {
		t.Fatalf("old finished deliveries should be removed: %d rows before, %d after", before, len(log))
	}
	for _, item := range log {
		finishedOld := !item.FinishedAt.IsZero() && item.FinishedAt.Before(recent.Add(time.Hour).Add(-30*24*time.Hour))
		if finishedOld {
			t.Fatalf("a delivery finished before the retention period must be gone: %+v", item)
		}
		if item.AlertID == old[0].ID {
			t.Fatalf("deliveries of a removed alert must be gone: %+v", item)
		}
	}
	kept := false
	for _, item := range log {
		if item.AlertID == fresh[0].ID {
			kept = true
		}
	}
	if !kept {
		t.Fatal("recent deliveries must be kept")
	}
}

var storeSuite = []struct {
	name string
	run  func(t *testing.T, f *fixture)
}{
	{"rules", suiteRules},
	{"evaluate", suiteEvaluate},
	{"evaluate concurrently", suiteEvaluateConcurrently},
	{"fan out", suiteFanOut},
	{"alerts", suiteAlerts},
	{"endpoints", suiteEndpoints},
	{"claim", suiteClaim},
	{"claim concurrently", suiteClaimConcurrently},
	{"test start", suiteTestStart},
	{"purge", suitePurge},
	{"cleanup", suiteCleanup},
	{"candidates", suiteCandidates},
	{"target bounds", suiteTargetBounds},
	{"sweep", suiteSweep},
	{"chat channels", suiteChat},
}

func TestMemoryStoreSuite(t *testing.T) {
	for _, item := range storeSuite {
		t.Run(item.name, func(t *testing.T) { item.run(t, memoryFixture(t)) })
	}
}

func TestPostgresStoreSuite(t *testing.T) {
	for _, item := range storeSuite {
		t.Run(item.name, func(t *testing.T) { item.run(t, postgresFixture(t)) })
	}
}
