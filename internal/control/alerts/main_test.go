package alerts

import (
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	if name := os.Getenv("PGDATABASE_SCRATCH"); name != "" {
		os.Setenv("PGDATABASE", name)
	}
	os.Exit(m.Run())
}
