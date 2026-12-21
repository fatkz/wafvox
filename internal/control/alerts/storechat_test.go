package alerts

import (
	"context"
	"testing"
	"time"

	"wafcore/internal/ids"
)

func (f *fixture) chatHook(org, address, kind string) Endpoint {
	f.t.Helper()
	id := ids.New("whk_")
	created, err := f.store.CreateEndpoint(context.Background(), org, Endpoint{
		ID: id, Org: org, Kind: kind, Target: targetOf(address), SealedURL: []byte("sealed address of " + id), URLDigest: digestOf(org, address), Enabled: true,
		Sealed: []byte("sealed value of " + id), SecretVersion: 1, CreatedAt: f.base, UpdatedAt: f.base,
	}, 10, AuditEntry{Actor: f.actorA, Action: "alert.webhook_create", TargetType: "alert_webhook", TargetID: id, Summary: map[string]any{"kind": kind}})
	if err != nil {
		f.t.Fatalf("%s endpoint could not be created: %v", kind, err)
	}
	return created
}

func suiteChat(t *testing.T, f *fixture) {
	ctx := context.Background()
	webhook := f.hook(f.orgA, "https://receiver.example.com/hook", true)
	slack := f.chatHook(f.orgA, "https://hooks.slack.com/services/T0/B0/one", ChannelSlack)
	teams := f.chatHook(f.orgA, "https://prod-12.westeurope.logic.azure.com/workflows/one/triggers/manual/paths/invoke", ChannelTeams)
	for _, want := range []Endpoint{webhook, slack, teams} {
		stored, err := f.store.Endpoint(ctx, f.orgA, want.ID)
		if err != nil || stored.Kind != want.Kind {
			t.Fatalf("the kind of an endpoint should be stored: %+v %v", stored, err)
		}
	}
	_, err := f.store.CreateEndpoint(ctx, f.orgA, Endpoint{
		ID: ids.New("whk_"), Org: f.orgA, Kind: "pager", Target: "pager.example.com:443", SealedURL: []byte("sealed address of a pager"), URLDigest: digestOf(f.orgA, "pager"), Enabled: true,
		Sealed: []byte("sealed value of a pager"), SecretVersion: 1, CreatedAt: f.base, UpdatedAt: f.base,
	}, 10, AuditEntry{})
	if err == nil {
		t.Fatal("an endpoint of an unknown kind must not be stored")
	}

	rule, err := f.store.CreateRule(ctx, f.orgA, Rule{
		ID: ids.New("rul_"), Kind: KindTaskBacklog, Enabled: true, Severity: SeverityWarning, Thresholds: map[string]float64{"count": 5}, CooldownSeconds: 600, ResolveAfter: 2,
		Channels: []string{ChannelInApp, ChannelWebhook, ChannelSlack, ChannelTeams, ChannelEmail}, CreatedAt: f.base, UpdatedAt: f.base,
	}, 64, AuditEntry{Actor: f.actorA, Action: "alert.rule_create", TargetType: "alert_rule"})
	if err != nil || len(rule.Channels) != 5 {
		t.Fatalf("a rule should hold every channel including Slack and Teams: %+v %v", rule, err)
	}

	f.raise(f.orgA, f.base, []string{ChannelSlack}, "refusal_series:slack-only")
	logged := f.log(f.orgA, DeliveryFilter{})
	if len(logged) != 1 || logged[0].Channel != ChannelSlack || logged[0].EndpointID != slack.ID || logged[0].State != DeliveryQueued {
		t.Fatalf("a notice for Slack should be queued for the Slack endpoint only: %+v", logged)
	}
	later := f.base.Add(time.Minute)
	f.raise(f.orgA, later, []string{ChannelWebhook, ChannelTeams}, "refusal_series:both")
	byChannel := map[string]string{}
	for _, row := range f.log(f.orgA, DeliveryFilter{}) {
		byChannel[row.Channel] += row.EndpointID + " "
	}
	if byChannel[ChannelWebhook] != webhook.ID+" " || byChannel[ChannelTeams] != teams.ID+" " || byChannel[ChannelSlack] != slack.ID+" " {
		t.Fatalf("each endpoint should receive notices of its own channel only: %v", byChannel)
	}
	if only := f.log(f.orgA, DeliveryFilter{Channel: ChannelTeams}); len(only) != 1 || only[0].EndpointID != teams.ID {
		t.Fatalf("the delivery log should be filtered by the Teams channel: %+v", only)
	}

	claimed := map[string]Job{}
	for {
		job := f.claim(later, wide)
		if job == nil {
			break
		}
		claimed[job.Delivery.Channel] = *job
	}
	if len(claimed) != 3 {
		t.Fatalf("deliveries of every endpoint kind should be claimed by the same queue: %v", claimed)
	}
	for channel, job := range claimed {
		if job.OrgName != f.named(f.orgA) || job.OrgName == "" || string(job.Sealed) == "" || string(job.SealedURL) == "" {
			t.Fatalf("%s: a claimed job should carry the organisation name and the sealed values: %+v", channel, job)
		}
	}
	if err := f.store.FinishDelivery(ctx, f.orgA, claimed[ChannelSlack].Delivery.ID, Attempt{State: DeliveryDelivered, StatusClass: "2xx", At: later}); err != nil {
		t.Fatalf("a Slack delivery should be finished like a webhook delivery: %v", err)
	}
	if stored, _ := f.store.Endpoint(ctx, f.orgA, slack.ID); stored.LastStatusClass != "2xx" {
		t.Fatalf("the Slack endpoint should show the outcome of its last delivery: %+v", stored)
	}

	test, err := f.store.StartTest(ctx, f.orgA, teams.ID, TestStart{
		Delivery: Delivery{ID: ids.New("dlv_"), CreatedAt: later, NextAttemptAt: later, ExpiresAt: later.Add(time.Minute)}, Body: []byte(`{"event":"test"}`), PerMinute: 10, Lease: time.Minute,
	}, AuditEntry{Actor: f.actorA, Action: "alert.webhook_test", TargetType: "alert_webhook", TargetID: teams.ID})
	if err != nil || test.Delivery.Channel != ChannelTeams || test.OrgName != f.named(f.orgA) {
		t.Fatalf("a test of a Teams endpoint should be logged under the Teams channel: %+v %v", test, err)
	}
	if other := f.log(f.orgB, DeliveryFilter{}); len(other) != 0 {
		t.Fatalf("another organisation must not see these deliveries: %+v", other)
	}
}
