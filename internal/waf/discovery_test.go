package waf

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

type discoveryVault struct{}

func (discoveryVault) Resolve(context.Context, string) ([]byte, error) {
	return []byte("unused"), nil
}

func discoveryDeps() Deps {
	return Deps{HTTP: &http.Client{}, Secrets: discoveryVault{}, Now: func() time.Time { return now }}
}

func TestDiscoverRefusesUnknownProvidersAndUnsafeSettings(t *testing.T) {
	RegisterDiscovery("discovery_guard", func(context.Context, map[string]string, Deps) (Discovery, error) {
		t.Fatal("discoverer must not run for refused input")
		return Discovery{}, nil
	})
	if _, err := Discover(context.Background(), "discovery_missing", map[string]string{}, discoveryDeps()); KindOf(err) != Unsupported || CodeOf(err) != "DISCOVERY_NOT_SUPPORTED" {
		t.Fatalf("a provider without discovery must be reported as unsupported: %v", err)
	}
	if _, err := Discover(context.Background(), "discovery_guard", map[string]string{}, Deps{}); CodeOf(err) != "DISCOVERY_UNAVAILABLE" {
		t.Fatalf("discovery without a client, vault and clock must be refused: %v", err)
	}
	for name, settings := range map[string]map[string]string{
		"raw credential in a reference": {"token_ref": "plain-token-value"},
		"uppercase key":                 {"Account": "a"},
		"empty value":                   {"account_id": ""},
		"line break":                    {"account_id": "a\nb"},
		"oversized value":               {"account_id": strings.Repeat("a", 513)},
	} {
		if _, err := Discover(context.Background(), "discovery_guard", settings, discoveryDeps()); CodeOf(err) != "SETTINGS_INVALID" {
			t.Fatalf("%s: expected SETTINGS_INVALID, got %v", name, err)
		}
	}
	if !slices.Contains(Discoverable(), "discovery_guard") {
		t.Fatalf("registered discovery must be listed: %v", Discoverable())
	}
}

func TestDiscoverCleansSortsAndCapsResources(t *testing.T) {
	RegisterDiscovery("discovery_shape", func(context.Context, map[string]string, Deps) (Discovery, error) {
		out := Discovery{Issues: []Limit{{Code: "ZONES_FORBIDDEN", Detail: "zone\x00list"}, {Code: "lower case", Detail: "dropped"}}}
		out.Resources = append(out.Resources,
			Resource{Kind: "zone", ID: "z2", Name: "b.example.com", Selectable: true, Settings: map[string]string{"zone_id": "z2"}},
			Resource{Kind: "list", ID: "l1", Name: "deny\r\nlist", Detail: strings.Repeat("d", 400), Selectable: true, Settings: map[string]string{"list_id": "l1"}},
			Resource{Kind: "zone", ID: "z1", Name: "a.example.com", Selectable: true, Settings: map[string]string{"zone_id": "z1"}},
			Resource{Kind: "list", ID: "l2", Name: "leaks", Selectable: true, Settings: map[string]string{"token_ref": "agent://secret/other"}},
			Resource{Kind: "list", ID: "l3", Name: "control", Selectable: true, Settings: map[string]string{"list_id": "a\x07b"}},
			Resource{Kind: "list", ID: "", Name: "nameless", Selectable: true, Settings: map[string]string{"list_id": "l4"}},
			Resource{Kind: "account", ID: "a1", Name: "account", Selectable: true},
		)
		return out, nil
	})
	found, err := Discover(context.Background(), "discovery_shape", map[string]string{"token_ref": "agent://secret/demo"}, discoveryDeps())
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, resource := range found.Resources {
		order = append(order, resource.Kind+":"+resource.ID)
	}
	if !slices.Equal(order, []string{"account:a1", "list:l1", "zone:z1", "zone:z2"}) {
		t.Fatalf("resources must be cleaned and sorted by kind and name: %v", order)
	}
	if found.Resources[0].Selectable || found.Resources[0].Settings == nil {
		t.Fatalf("a resource that fills no setting cannot be selectable: %+v", found.Resources[0])
	}
	if list := found.Resources[1]; list.Name != "deny  list" || len(list.Detail) != 200 || !list.Selectable {
		t.Fatalf("names and details must be single-line and bounded: %+v", list)
	}
	if len(found.Issues) != 1 || found.Issues[0].Code != "ZONES_FORBIDDEN" || found.Issues[0].Detail != "zone list" {
		t.Fatalf("issues must carry machine codes and clean text: %+v", found.Issues)
	}
	RegisterDiscovery("discovery_many", func(context.Context, map[string]string, Deps) (Discovery, error) {
		out := Discovery{}
		for index := range 250 {
			id := fmt.Sprintf("id%03d", index)
			out.Resources = append(out.Resources, Resource{Kind: "list", ID: id, Name: id, Selectable: true, Settings: map[string]string{"list_id": id}})
		}
		return out, nil
	})
	many, err := Discover(context.Background(), "discovery_many", map[string]string{}, discoveryDeps())
	if err != nil || len(many.Resources) != 200 || !many.Truncated {
		t.Fatalf("a long listing must be capped and marked truncated: %d %v %v", len(many.Resources), many.Truncated, err)
	}
}
