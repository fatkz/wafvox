package store

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"testing/fstest"
)

func file(text string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(text)}
}

func TestLoadOrdersMigrationsAndComputesChecksums(t *testing.T) {
	source := fstest.MapFS{
		"0002_second.sql": file("CREATE TABLE b ();\n"),
		"0001_first.sql":  file("CREATE TABLE a ();\n"),
		"embed.go":        file("package migrations\n"),
	}
	items, err := Load(source)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Version != 1 || items[0].Name != "first" || items[1].Version != 2 || items[1].Name != "second" {
		t.Fatalf("unexpected sequence: %+v", items)
	}
	sum := sha256.Sum256([]byte("CREATE TABLE a ();\n"))
	if items[0].Checksum != hex.EncodeToString(sum[:]) || items[0].SQL != "CREATE TABLE a ();\n" {
		t.Fatalf("unexpected digest: %+v", items[0])
	}
}

func TestLoadRejectsInvalidSets(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"empty set":           {},
		"sequence with a gap": {"0001_a.sql": file("SELECT 1;"), "0003_c.sql": file("SELECT 1;")},
		"duplicate sequence":  {"0001_a.sql": file("SELECT 1;"), "0001_b.sql": file("SELECT 2;")},
		"bad name":            {"first.sql": file("SELECT 1;")},
		"empty file":          {"0001_a.sql": file("  \n")},
		"starts from zero":    {"0000_a.sql": file("SELECT 1;")},
	}
	for name, source := range cases {
		if items, err := Load(source); err == nil {
			t.Errorf("%s was accepted: %+v", name, items)
		}
	}
}
