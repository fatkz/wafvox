package tasks_test

import (
	"testing"

	"wafcore/internal/ids"
	"wafcore/internal/waf/tasks"
	"wafcore/internal/waf/tasks/storetest"
)

func unique(prefix string) string {
	return ids.New(prefix + "_")
}

func TestMemoryStore(t *testing.T) {
	storetest.Run(t, storetest.Harness{Store: tasks.NewMemoryStore(), Unique: unique})
}

func TestMemorySmoke(t *testing.T) {
	storetest.Smoke(t, storetest.Harness{Store: tasks.NewMemoryStore(), Unique: unique})
}

func TestMemoryDifferentialHarness(t *testing.T) {
	storetest.Differential(t, tasks.NewMemoryStore(), tasks.NewMemoryStore(), unique, 60)
}

func TestMemoryProperties(t *testing.T) {
	storetest.Property(t, storetest.Harness{Store: tasks.NewMemoryStore(), Unique: unique}, 500)
}
