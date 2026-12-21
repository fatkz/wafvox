package manage_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"wafcore/internal/control/manage"
)

type fileProfile struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Transport    string   `json:"transport"`
	Config       []string `json:"config"`
	Mode         string   `json:"mode"`
	VerifiedLive bool     `json:"verified_live"`
}

type providerView struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Transport    string   `json:"transport"`
	Config       []string `json:"config"`
	Custom       bool     `json:"custom"`
	Mode         string   `json:"mode"`
	VerifiedLive bool     `json:"verified_live"`
	Status       string   `json:"status"`
}

var customKinds = []string{"custom_rest", "custom_webhook", "custom_feed"}

func providerFile(t *testing.T) []fileProfile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "connectors", "providers.json"))
	if err != nil {
		t.Fatalf("provider catalogue could not be read: %v", err)
	}
	var out []fileProfile
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("provider catalogue could not be decoded: %v", err)
	}
	if len(out) != 13 {
		t.Fatalf("expected 13 providers in the catalogue file: %d", len(out))
	}
	return out
}

func TestCatalogueTableEqualsProviderFile(t *testing.T) {
	file := providerFile(t)
	table := manage.Catalogue()
	if len(table) != len(file)+len(customKinds) {
		t.Fatalf("table must hold 13 providers and 3 custom kinds: %d", len(table))
	}
	for index, want := range file {
		got := table[index]
		if got.ID != want.ID || got.Name != want.Name || got.Transport != want.Transport || got.Custom {
			t.Fatalf("provider %d drifted from the file: table %+v, file %+v", index, got, want)
		}
		if !reflect.DeepEqual(got.Config, want.Config) {
			t.Fatalf("%s setting keys drifted from the file: table %v, file %v", want.ID, got.Config, want.Config)
		}
		if want.Mode != "dry_run" || want.VerifiedLive {
			t.Fatalf("file claims live verification for %s: %+v", want.ID, want)
		}
	}
	for index, id := range customKinds {
		got := table[len(file)+index]
		if got.ID != id || !got.Custom || len(got.Config) != 0 || got.Name == "" || got.Transport == "" {
			t.Fatalf("expected custom kind %s: %+v", id, got)
		}
	}
	table[0].Config[0] = "corrupted"
	if again := manage.Catalogue(); again[0].Config[0] != file[0].Config[0] {
		t.Fatalf("a catalogue copy must not be able to change the package table: %v", again[0].Config)
	}
}

func TestProvidersRouteNeverClaimsLiveVerification(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	file := providerFile(t)
	var out struct {
		Providers []providerView `json:"providers"`
	}
	expect(t, k.owner.Do("GET", api+"/providers", nil), 200, "", "provider catalogue").JSON(t, &out)
	if len(out.Providers) != len(file)+len(customKinds) {
		t.Fatalf("catalogue must return 16 entries: %d", len(out.Providers))
	}
	for index, item := range out.Providers {
		if item.Mode != "dry_run" || item.VerifiedLive || item.Status != "local contract passed" {
			t.Fatalf("%s must not claim live verification: %+v", item.ID, item)
		}
		if index >= len(file) {
			if item.ID != customKinds[index-len(file)] || !item.Custom || item.Config == nil {
				t.Fatalf("custom kind entry is wrong: %+v", item)
			}
			continue
		}
		want := file[index]
		if item.ID != want.ID || item.Name != want.Name || item.Transport != want.Transport || item.Custom || !reflect.DeepEqual(item.Config, want.Config) {
			t.Fatalf("catalogue response drifted from the file: %+v / %+v", item, want)
		}
	}
}

func TestEveryCatalogueProviderAcceptsExactlyItsOwnKeys(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	for _, profile := range manage.Catalogue() {
		if profile.Custom {
			continue
		}
		settings := map[string]any{}
		for _, key := range profile.Config {
			settings[key] = "value-1"
			if strings.HasSuffix(key, "_ref") {
				settings[key] = "agent://secret/" + strings.ReplaceAll(profile.ID, "_", "-")
			}
		}
		body := k.cloudflare(strings.ReplaceAll(profile.ID, "_", "-"))
		body["provider"], body["settings"] = profile.ID, settings
		created := k.create(body)
		if created.Provider != profile.ID || len(created.Settings) != len(profile.Config) {
			t.Fatalf("%s must be creatable with its own keys: %+v", profile.ID, created)
		}
		for _, key := range profile.Config {
			if !strings.HasSuffix(key, "_ref") {
				continue
			}
			broken := k.cloudflare(strings.ReplaceAll(profile.ID, "_", "-") + "-raw")
			settings[key] = canary
			broken["provider"], broken["settings"] = profile.ID, settings
			got := expect(t, k.owner.Do("POST", api+"/connectors", broken), 400, "SECRET_NOT_ALLOWED", profile.ID+" raw value in a reference field")
			leaks(t, "rejection response", string(got.Body))
			settings[key] = "agent://secret/" + strings.ReplaceAll(profile.ID, "_", "-")
		}
		for _, key := range profile.Config {
			missing := k.cloudflare(strings.ReplaceAll(profile.ID, "_", "-") + "-missing")
			partial := map[string]any{}
			for name, value := range settings {
				if name != key {
					partial[name] = value
				}
			}
			missing["provider"], missing["settings"] = profile.ID, partial
			expect(t, k.owner.Do("POST", api+"/connectors", missing), 400, "CONNECTOR_INVALID", profile.ID+" missing key "+key)
		}
	}
	if total := h.count(k.tenant, "connectors"); total != 13 {
		t.Fatalf("one connector must exist for each of the thirteen providers: %d", total)
	}
}

func TestInjectedCatalogueReplacesDefault(t *testing.T) {
	h := setupWith(t, manage.Deps{Providers: []manage.Profile{{ID: "only_one", Name: "Only provider", Transport: "rest", Config: []string{"zone_id", "token_ref"}}}})
	k := h.tenant()
	var out struct {
		Providers []providerView `json:"providers"`
	}
	expect(t, k.owner.Do("GET", api+"/providers", nil), 200, "", "provider catalogue").JSON(t, &out)
	if len(out.Providers) != 1 || out.Providers[0].ID != "only_one" || out.Providers[0].VerifiedLive {
		t.Fatalf("the injected catalogue must be used: %+v", out.Providers)
	}
	expect(t, k.owner.Do("POST", api+"/connectors", k.cloudflare("cf-main")), 400, "PROVIDER_UNKNOWN", "provider outside the catalogue")
	body := k.cloudflare("only-main")
	body["provider"], body["settings"] = "only_one", map[string]any{"zone_id": "zone-1", "token_ref": secretRef}
	expect(t, k.owner.Do("POST", api+"/connectors", body), 201, "", "provider from the injected catalogue")
}
