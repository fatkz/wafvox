package main

import (
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/alerts"
	ledger "wafcore/internal/control/usage"
)

func TestAlertConfigDefaultsAllowNoPrivateReceiver(t *testing.T) {
	cfg, err := loadAlertConfig(environment(nil))
	if err != nil {
		t.Fatalf("defaults were refused: %v", err)
	}
	if len(cfg.allow) != 0 || cfg.interval != time.Minute || cfg.poll != 5*time.Second {
		t.Fatalf("defaults: %+v", cfg)
	}
	lowest := map[string]float64{}
	for _, spec := range alerts.Kinds() {
		for _, bound := range spec.Bounds {
			lowest[spec.Kind+"."+bound.Name] = bound.Min
		}
	}
	if float64(cfg.rules.RefusalThreshold) != lowest["refusal_series.count"] || float64(cfg.rules.DroppedThreshold) != lowest["events_dropped.count"] || float64(cfg.rules.SurgeFactorPercent) != lowest["traffic_surge.factor_percent"] {
		t.Fatalf("signals must be reported from the lowest threshold a rule may use, so that the rule decides: %+v against %v", cfg.rules, lowest)
	}
	if cfg.rules.Lag != ledger.DefaultRules().Lag || cfg.rules.GapAfter != ledger.DefaultRules().GapAfter {
		t.Fatalf("timing defaults changed: %+v", cfg.rules)
	}
}

func TestAlertConfigReadsAndValidatesItsSettings(t *testing.T) {
	cfg, err := loadAlertConfig(environment(map[string]string{
		"CONTROL_ALERT_WEBHOOK_ALLOW": " hooks.internal:8443 , ,second.internal:9443",
		"CONTROL_ALERT_INTERVAL":      "2s", "CONTROL_ALERT_POLL": "250ms",
		"CONTROL_SIGNAL_GAP_AFTER": "3s", "CONTROL_SIGNAL_LAG": "1m", "CONTROL_SIGNAL_REFUSAL_WINDOW": "2m", "CONTROL_SIGNAL_SILENT_AFTER": "5m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.allow, "|") != "hooks.internal:8443|second.internal:9443" || cfg.interval != 2*time.Second || cfg.poll != 250*time.Millisecond {
		t.Fatalf("settings: %+v", cfg)
	}
	if cfg.rules.GapAfter != 3*time.Second || cfg.rules.Lag != time.Minute || cfg.rules.RefusalWindow != 2*time.Minute || cfg.rules.SilentAfter != 5*time.Minute {
		t.Fatalf("signal rules: %+v", cfg.rules)
	}
	if cfg.rules.SurgeWindow != ledger.DefaultRules().SurgeWindow {
		t.Fatalf("settings that were not given must keep their defaults: %+v", cfg.rules)
	}
	for name, value := range map[string]string{
		"CONTROL_ALERT_INTERVAL": "1500ms", "CONTROL_ALERT_POLL": "2h", "CONTROL_SIGNAL_GAP_AFTER": "soon",
		"CONTROL_SIGNAL_LAG": "10s", "CONTROL_SIGNAL_REFUSAL_WINDOW": "30s", "CONTROL_SIGNAL_SILENT_AFTER": "48h",
	} {
		if _, err := loadAlertConfig(environment(map[string]string{name: value})); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s=%s must be refused with an error that names the setting, got %v", name, value, err)
		}
	}
}
