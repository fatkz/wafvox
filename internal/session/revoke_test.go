package session_test

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/session"
	"wafcore/internal/session/revoketest"
)

func TestMemoryRevocations(t *testing.T) {
	var counter atomic.Int64
	revoketest.Run(t, session.NewMemoryRevocations(), func(prefix string) string {
		return fmt.Sprintf("%s-%d", prefix, counter.Add(1))
	})
}

func TestDenylistAddIsImmediateAndKeepsTheLongerExpiry(t *testing.T) {
	deny := session.NewDenylist()
	now := time.Date(2027, 2, 3, 10, 0, 0, 0, time.UTC)
	ref := strings.Repeat("c3", 32)
	deny.Add(ref, now.Add(time.Hour))
	deny.Add(ref, now.Add(time.Minute))
	if !deny.Revoked(ref, now.Add(30*time.Minute)) || deny.Revoked(ref, now.Add(time.Hour)) || deny.Revoked(strings.Repeat("d4", 32), now) {
		t.Fatal("unexpected local revocation list")
	}
}
