package enforce_test

import (
	"testing"

	"wafcore/internal/enforce"
	"wafcore/internal/enforce/storetest"
	"wafcore/internal/ids"
)

func unique(prefix string) string {
	return ids.New(prefix + "_")
}

func TestMemoryStore(t *testing.T) {
	storetest.Run(t, storetest.Harness{Store: enforce.NewMemoryStore(), Unique: unique})
}
