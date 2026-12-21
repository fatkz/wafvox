package alerts

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"wafcore/internal/ids"
	"wafcore/migrations"
)

func widening(t *testing.T) string {
	t.Helper()
	text, err := fs.ReadFile(migrations.FS, "0020_alert_chat.sql")
	if err != nil {
		t.Fatalf("migration could not be read: %v", err)
	}
	start := strings.Index(string(text), "UPDATE waf.alert_rules")
	if start < 0 {
		t.Fatal("migration has no statement that widens alert rules")
	}
	end := strings.Index(string(text)[start:], ";")
	return string(text)[start : start+end]
}

func TestPostgresChatMigrationWidensOnlyUntouchedDefaultRules(t *testing.T) {
	f := postgresFixture(t)
	ctx := context.Background()
	create := func(kind string, isDefault bool, channels ...string) string {
		rule, err := f.store.CreateRule(ctx, f.orgA, Rule{
			ID: ids.New("rul_"), Kind: kind, Enabled: true, Severity: SeverityWarning, Thresholds: map[string]float64{}, CooldownSeconds: 600, ResolveAfter: 2,
			Channels: channels, Default: isDefault, CreatedAt: f.base, UpdatedAt: f.base,
		}, 64, AuditEntry{Actor: f.actorA, Action: "alert.rule_create", TargetType: "alert_rule"})
		if err != nil {
			t.Fatalf("rule could not be created: %v", err)
		}
		return rule.ID
	}
	every := create(KindUsageStorage, true, ChannelInApp, ChannelWebhook, ChannelEmail)
	reordered := create(KindUsageEpoch, true, ChannelEmail, ChannelInApp, ChannelWebhook)
	custom := create(KindRestrictionStuck, false, ChannelInApp, ChannelWebhook, ChannelEmail)
	narrowed := create(KindRefusalDisputed, true, ChannelInApp, ChannelWebhook)
	edited := create(KindTaskBacklog, true, ChannelInApp, ChannelEmail)
	if _, err := f.store.UpdateRule(ctx, f.orgA, edited, func(current Rule) (Rule, AuditEntry, error) {
		current.Channels, current.UpdatedAt, current.UpdatedBy = []string{ChannelInApp, ChannelWebhook, ChannelEmail}, f.base.Add(interval), f.actorA.UserID
		return current, AuditEntry{Actor: f.actorA, Action: "alert.rule_update", TargetType: "alert_rule", TargetID: edited}, nil
	}); err != nil {
		t.Fatalf("default rule could not be edited: %v", err)
	}
	read := func() map[string]Rule {
		out := map[string]Rule{}
		for _, rule := range f.rules(f.orgA) {
			out[rule.ID] = rule
		}
		return out
	}
	before := read()
	if affected, code := f.exec(f.orgA, widening(t)); code != "" || affected != 2 {
		t.Fatalf("the migration should widen exactly the two untouched default rules, affected %d (%s)", affected, code)
	}
	after := read()
	all := []string{ChannelInApp, ChannelWebhook, ChannelSlack, ChannelTeams, ChannelEmail}
	for _, id := range []string{every, reordered} {
		got, was := after[id], before[id]
		if !slices.Equal(got.Channels, all) || got.Revision != was.Revision+1 || got.UpdatedAt.Equal(was.UpdatedAt) || got.UpdatedBy != "" {
			t.Fatalf("a default rule that used every channel should gain Slack and Teams with a new revision: %+v (before %+v)", got, was)
		}
	}
	if was := before[edited]; was.Revision != 2 || was.UpdatedBy != f.actorA.UserID || !slices.Equal(was.Channels, []string{ChannelInApp, ChannelWebhook, ChannelEmail}) {
		t.Fatalf("the edited default rule should hold the three earlier channels by choice: %+v", was)
	}
	for _, id := range []string{custom, narrowed, edited} {
		got, was := after[id], before[id]
		if !slices.Equal(got.Channels, was.Channels) || got.Revision != was.Revision || !got.UpdatedAt.Equal(was.UpdatedAt) {
			t.Fatalf("a custom rule or an edited or narrowed default rule must stay as it is: %+v (before %+v)", got, was)
		}
	}
}
