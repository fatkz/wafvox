package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/control/core"
	"wafcore/internal/control/review"
)

func TestAIConfigReadsTheEndpointAllowList(t *testing.T) {
	cfg, err := loadAIConfig(environment(nil), files(nil))
	if err != nil || len(cfg.allow) != 0 {
		t.Fatalf("without the setting no private address is allowed: %+v %v", cfg.allow, err)
	}
	cfg, err = loadAIConfig(environment(map[string]string{"CONTROL_AI_ENDPOINT_ALLOW": " aisim:443 , models.internal:8443,,10.20.0.5:11434"}), files(nil))
	if err != nil || strings.Join(cfg.allow, "|") != "aisim:443|models.internal:8443|10.20.0.5:11434" {
		t.Fatalf("allow list: %+v %v", cfg.allow, err)
	}
	for _, bad := range []string{"aisim", "aisim:0", "aisim:70000", "https://aisim:443", ":443", "aisim:https"} {
		if _, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_ENDPOINT_ALLOW": bad}), files(nil)); err == nil || !strings.Contains(err.Error(), "CONTROL_AI_ENDPOINT_ALLOW") {
			t.Fatalf("entry %q should stop the start and name the setting: %v", bad, err)
		}
	}
}

func TestAIConfigCanForbidPanelConnections(t *testing.T) {
	for value, want := range map[string]bool{"": false, "on": false, "off": true} {
		cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_PANEL_CONNECTIONS": value}), files(nil))
		if err != nil || cfg.forbidden != want {
			t.Fatalf("value %q: forbidden %v, error %v", value, cfg.forbidden, err)
		}
		var out bytes.Buffer
		deps := reviewDeps(&core.App{Now: time.Now}, cfg, &out)
		if deps.PanelForbidden != want || strings.Contains(out.String(), "forbidden") != want {
			t.Fatalf("value %q: deps %v, notice %q", value, deps.PanelForbidden, out.String())
		}
	}
	for _, bad := range []string{"no", "false", "0", "OFF"} {
		if _, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_PANEL_CONNECTIONS": bad}), files(nil)); err == nil || !strings.Contains(err.Error(), "CONTROL_AI_PANEL_CONNECTIONS") {
			t.Fatalf("value %q should stop the start: %v", bad, err)
		}
	}
}

func TestConnectorBuildsGuardedClientsThatNeedNoLedger(t *testing.T) {
	ledger := filepath.Join(t.TempDir(), "state", "ledger.json")
	cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_LEDGER_PATH": ledger}), files(nil))
	if err != nil {
		t.Fatal(err)
	}
	outbound, err := review.NewOutbound(cfg.allow, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	connect := connector(cfg, outbound, &logs)
	secret := "sk-" + strings.Repeat("c", 30)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, address := range []string{"https://10.9.8.7/v1", "https://127.0.0.1:8443/v1", "https://169.254.169.254/v1", "https://[::1]:8443/v1"} {
		made, err := connect(review.ConnectionSpec{Org: "org", Kind: review.ProviderCompatible, Address: address, DecisionModel: "judge-small", DraftModel: "judge-small", Key: ai.NewSecret(secret)})
		if err != nil || made.External == nil || made.Close == nil {
			t.Fatalf("%s: a custom endpoint client should be built: %v", address, err)
		}
		if _, err := made.External.Classifier().Classify(ctx, classifyRequest(t, "garden chairs")); !errors.Is(err, ai.ErrTargetRefused) {
			t.Fatalf("%s: the client must refuse to dial a private address: %v", address, err)
		}
		made.Close()
	}
	if _, err := connect(review.ConnectionSpec{Kind: review.ProviderCompatible, Address: "http://models.example.net/v1", DecisionModel: "judge-small", DraftModel: "judge-small"}); err == nil {
		t.Fatal("a plain http address produced a client")
	}
	own := testKey("o")
	made, err := connect(review.ConnectionSpec{Org: "org", Kind: review.ProviderCeleris, Key: ai.NewSecret(own)})
	if err != nil || made.External == nil || made.Resume == nil || made.Close == nil {
		t.Fatalf("a client for the built-in service with the key of an organisation: %v", err)
	}
	if estimate, err := made.External.EstimateClassify(classifyRequest(t, "garden chairs")); err != nil || estimate <= 0 {
		t.Fatalf("estimate: %d %v", estimate, err)
	}
	closed := ai.WithSendGate(ctx, func() bool { return false })
	if _, err := made.External.Classifier().Classify(closed, classifyRequest(t, "garden chairs")); !errors.Is(err, ai.ErrNotSent) {
		t.Fatalf("the organisation's own key is not bounded by the installation ledger, the call should have reached the send gate: %v", err)
	}
	if _, err := os.Stat(ledger); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a panel connection touched the installation ledger: %v", err)
	}
	if _, err := connect(review.ConnectionSpec{Kind: review.ProviderCeleris, Key: ai.NewSecret("has spaces in it")}); err == nil {
		t.Fatal("a malformed key produced a client")
	}
	if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), own) || strings.Contains(logs.String(), "10.9.8.7") {
		t.Fatalf("the log carries a key or a refused address: %s", logs.String())
	}
}

func TestReviewDepsEnablePanelConnectionsWithAKeyOfTheInstallation(t *testing.T) {
	one := &core.App{Now: time.Now, Config: core.Config{MFAKey: bytes.Repeat([]byte{1}, 32)}}
	two := &core.App{Now: time.Now, Config: core.Config{MFAKey: bytes.Repeat([]byte{2}, 32)}}
	cfg, err := loadAIConfig(environment(map[string]string{"CONTROL_AI_ENDPOINT_ALLOW": "aisim:443"}), files(nil))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	first, second := reviewDeps(one, cfg, &out), reviewDeps(two, cfg, &bytes.Buffer{})
	if len(first.SealKey) != 32 || first.Outbound == nil || first.Connect == nil || first.External != nil {
		t.Fatalf("panel connections must be available without an installation key: %+v", first)
	}
	if bytes.Equal(first.SealKey, second.SealKey) || bytes.Equal(first.SealKey, one.Config.MFAKey) {
		t.Fatal("the sealing key must be derived from the secret of the installation and differ from it")
	}
	if !strings.Contains(out.String(), "1 private address exception") {
		t.Fatalf("the start notice should name the number of exceptions: %q", out.String())
	}
	if _, err := review.New(first); err != nil {
		t.Fatalf("the service should start with these settings: %v", err)
	}
}
