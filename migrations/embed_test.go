package migrations

import (
	"testing"

	"wafcore/internal/store"
)

func TestEmbeddedMigrationsFormValidSequence(t *testing.T) {
	items, err := store.Load(FS)
	if err != nil {
		t.Fatal(err)
	}
	if items[0].Name != "installation" {
		t.Fatalf("unexpected first migration: %s", items[0].Name)
	}
}
