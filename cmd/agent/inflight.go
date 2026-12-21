package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"

	"wafcore/internal/httpx"
	"wafcore/internal/ids"
)

type inflight struct {
	current atomic.Int64
	refused atomic.Int64
	limit   int64
}

func admissionLimit(getenv func(string) string) (int64, error) {
	raw := getenv("AGENT_MAX_INFLIGHT")
	if raw == "" {
		return 1024, nil
	}
	limit, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || limit < 0 || limit > 1_000_000 {
		return 0, errors.New("AGENT_MAX_INFLIGHT must be a whole number from 0 to 1000000")
	}
	return limit, nil
}

type tracked struct {
	gauge *inflight
	next  http.Handler
}

func (t *tracked) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	open := t.gauge.current.Add(1)
	defer t.gauge.current.Add(-1)
	if limit := t.gauge.limit; limit > 0 && open > limit {
		t.gauge.refused.Add(1)
		id := ids.New("req_")
		w.Header().Set("X-Request-Id", id)
		httpx.WriteUnavailable(w, 1, id)
		return
	}
	t.next.ServeHTTP(w, r)
}

func (f *inflight) wrap(next http.Handler) http.Handler {
	return &tracked{gauge: f, next: next}
}

func (f *inflight) WriteMetrics(w io.Writer) {
	fmt.Fprintf(w, "waf_inflight_requests %d\n", f.current.Load())
	if f.limit > 0 {
		fmt.Fprintf(w, "waf_inflight_limit %d\nwaf_overload_refused_total %d\n", f.limit, f.refused.Load())
	}
}
