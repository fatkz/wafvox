package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wafcore/internal/control/events"
	"wafcore/internal/control/olap"
	ledger "wafcore/internal/control/usage"
	"wafcore/internal/secretfile"
	"wafcore/internal/usagewire"
)

func loadOLAP(dir string, out io.Writer) (*olap.Sink, error) {
	chURL := strings.TrimSpace(os.Getenv("CONTROL_CLICKHOUSE_URL"))
	if chURL == "" {
		return nil, nil
	}
	chDB := env("CONTROL_CLICKHOUSE_DATABASE", "waf_analytics")
	password, err := secretfile.Read(filepath.Join(env("SECRETS_DIR", "/run/secrets/waf"), "clickhouse_password"))
	if err != nil {
		return nil, err
	}
	client, err := olap.NewClient(olap.Endpoint{URL: chURL, Database: chDB, User: "waf_writer", Password: password})
	if err != nil {
		return nil, err
	}
	return olap.Open(olap.Config{
		Dir:    filepath.Join(dir, "olap-queue"),
		Client: client,
		Logger: slog.New(slog.NewTextHandler(out, nil)),
	})
}

func olapRun(ctx context.Context, sink *olap.Sink) {
	if sink != nil {
		sink.Run(ctx)
	}
}

func olapMinuteHook(sink *olap.Sink) ledger.MinuteHook {
	if sink == nil {
		return nil
	}
	return func(orgID, envID, siteID, agentID string, minutes []usagewire.Minute, receivedAt time.Time) {
		batch := make([]olap.Minute, len(minutes))
		for i, m := range minutes {
			batch[i] = olap.Minute{OrgID: orgID, EnvironmentID: envID, SiteID: siteID, AgentID: agentID, ReceivedAt: receivedAt, Record: m}
		}
		sink.Minutes(batch)
	}
}

func olapEventHook(sink *olap.Sink) events.EventHook {
	if sink == nil {
		return nil
	}
	return func(orgID, envID, siteID, agentID string, records []events.EventRecord, receivedAt time.Time) {
		batch := make([]olap.Event, len(records))
		for i, r := range records {
			batch[i] = olap.Event{OrgID: orgID, EnvironmentID: envID, SiteID: siteID, AgentID: agentID, RequestID: r.RequestID, DecisionID: r.DecisionID, RouteID: r.RouteID, PolicyVersion: r.PolicyVersion, Mode: r.Mode, Action: r.Action, WouldAction: r.WouldAction, Origin: r.Origin, Severity: r.Severity, ReasonCode: r.ReasonCode, RuleID: r.RuleID, Field: r.Field, HTTPStatus: r.HTTPStatus, ClientAddress: r.ClientAddress, SessionRef: r.SessionRef, SubjectRef: r.SubjectRef, At: r.At, ReceivedAt: receivedAt}
		}
		sink.Events(batch)
	}
}
