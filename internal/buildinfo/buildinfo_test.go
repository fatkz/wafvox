package buildinfo

import (
	"strings"
	"testing"
)

func TestProductNameDefault(t *testing.T) {
	t.Setenv("PRODUCT_NAME", "")
	if got := ProductName(); got != "WAF Console" {
		t.Fatalf("unexpected default name: %q", got)
	}
}

func TestProductNameConfigured(t *testing.T) {
	t.Setenv("PRODUCT_NAME", "  Example Shield 2  ")
	if got := ProductName(); got != "Example Shield 2" {
		t.Fatalf("configured name was not read: %q", got)
	}
}

func TestProductNameRejectsUnsafeValues(t *testing.T) {
	for _, raw := range []string{"<script>", "name\nline", strings.Repeat("a", 49), "a\x00b", "{{x}}"} {
		if got := NormalizeProductName(raw); got != DefaultProductName {
			t.Fatalf("unsafe name was accepted: %q -> %q", raw, got)
		}
	}
}

func TestBannerCarriesComponentAndVersion(t *testing.T) {
	t.Setenv("PRODUCT_NAME", "Shield")
	if got := Banner("agent"); got != "Shield agent "+Version {
		t.Fatalf("unexpected title: %q", got)
	}
}
