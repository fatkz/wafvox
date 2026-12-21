package registry_test

import (
	"net/netip"
	"testing"

	"wafcore/internal/waf/registry"
	"wafcore/internal/waf/registry/registrytest"
)

func TestMemoryStore(t *testing.T) {
	n := 0
	registrytest.Run(t, registry.NewMemoryStore(), func(prefix string) string {
		n++
		return prefix + "-" + string(rune('a'+n))
	})
}

func TestEntryScopeAndExceptions(t *testing.T) {
	e := registrytest.Sample("cf_search")
	if !e.Covers("shop.example.com", "GET", "/search") || e.Covers("shop.example.com", "POST", "/search") || e.Covers("shop.example.com", "GET", "/orders") || e.Covers("other.example.com", "GET", "/search") {
		t.Fatal("unexpected scope match")
	}
	if !e.Excepted(netip.MustParseAddr("198.51.100.77")) || !e.Excepted(netip.MustParseAddr("203.0.113.9")) || e.Excepted(netip.MustParseAddr("203.0.113.10")) {
		t.Fatal("unexpected exception match")
	}
}
