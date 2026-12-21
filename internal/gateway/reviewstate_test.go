package gateway

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"wafcore/internal/aisample"
	"wafcore/internal/sampler"
)

func reviewStateOf(t *testing.T, w *reviewWorld, path, body string, want int) string {
	t.Helper()
	rec := send(w.Gateway, "POST", path, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/json")
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
	})
	if rec.Code != want {
		t.Fatalf("%s: status %d, want %d", path, rec.Code, want)
	}
	return record(t, w.Gateway, rec.Header().Get("X-Request-Id")).ModelState
}

func TestRecordReportsDisabledWhileReviewIsOff(t *testing.T) {
	w := reviewGateway(t, aisample.Sampling{})
	if got := reviewStateOf(t, w, "/teams/blue/notes", `{"text":"meet at nine"}`, http.StatusOK); got != sampler.StateDisabled {
		t.Fatalf("review state %q, want disabled", got)
	}
	g := build(t, newOrigin(t, nil))
	rec := send(g, "GET", "/search?q=pen", nil)
	if got := record(t, g, rec.Header().Get("X-Request-Id")).ModelState; got != sampler.StateDisabled {
		t.Fatalf("gateway without a sampler reports %q, want disabled", got)
	}
}

func TestRecordReportsQueuedOnlyForSampledRequests(t *testing.T) {
	w := reviewGateway(t, everything())
	if got := reviewStateOf(t, w, "/teams/blue/notes", `{"text":"meet at nine near the harbour"}`, http.StatusOK); got != sampler.StateQueued {
		t.Fatalf("sampled request reports %q, want queued", got)
	}
	w.await(t, 1)
	if got := reviewStateOf(t, w, "/teams/blue/notes", `{"text":"<script>alert(1)</script>"}`, http.StatusForbidden); got != sampler.StateNotSelected {
		t.Fatalf("security block reports %q, want not_selected", got)
	}
	rec := send(w.Gateway, "GET", "/nowhere", nil)
	if got := record(t, w.Gateway, rec.Header().Get("X-Request-Id")).ModelState; got != sampler.StateNotSelected {
		t.Fatalf("unknown route reports %q, want not_selected", got)
	}
	if stats := w.sampler.Stats(); stats.Accepted != 1 {
		t.Fatalf("exactly one sample was expected: %+v", stats)
	}
}

func TestRecordReportsNotSelectedWhenTheShareIsZero(t *testing.T) {
	limits := everything()
	limits.RandomPerMillion = 0
	w := reviewGateway(t, limits)
	if got := reviewStateOf(t, w, "/teams/blue/notes", `{"text":"meet at nine"}`, http.StatusOK); got != sampler.StateNotSelected {
		t.Fatalf("review state %q, want not_selected", got)
	}
	if stats := w.sampler.Stats(); stats.Offered != 0 {
		t.Fatalf("a request outside the share was offered: %+v", stats)
	}
}
