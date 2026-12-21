package ids

import (
	"regexp"
	"testing"
	"time"
)

var contract = regexp.MustCompile(`^[a-zA-Z0-9_-]{12,80}$`)

func TestIdentifiersMatchContractPattern(t *testing.T) {
	for _, prefix := range []string{"req_", "dec_", "rsp_", "evt_"} {
		id := New(prefix)
		if !contract.MatchString(id) || len(id) != len(prefix)+26 || id[:len(prefix)] != prefix {
			t.Fatalf("ID does not match the contract: %q", id)
		}
	}
}

func TestIdentifiersAreUnique(t *testing.T) {
	seen := map[string]bool{}
	now := time.Now()
	for i := 0; i < 200000; i++ {
		id := NewAt("req_", now)
		if seen[id] {
			t.Fatalf("duplicate ID: %s", id)
		}
		seen[id] = true
	}
}

func TestIdentifiersSortByTime(t *testing.T) {
	base := time.UnixMilli(1797465600000)
	earlier := NewAt("req_", base)
	later := NewAt("req_", base.Add(time.Millisecond))
	if !(earlier[:14] < later[:14]) {
		t.Fatalf("time prefix is not ordered: %s %s", earlier, later)
	}
	if NewAt("", time.UnixMilli(0))[:10] != "0000000000" {
		t.Fatal("unexpected time encoding")
	}
}

func BenchmarkNew(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		New("req_")
	}
}
