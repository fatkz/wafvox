package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/tlsx"
)

var agentMetrics = map[string]string{
	"waf_request_duration_seconds_count": "served",
	"waf_inflight_requests":              "inflight",
	"waf_state_store_configured":         "state_store_configured",
	"waf_state_store_loaded":             "state_store_loaded",
	"waf_state_store_up":                 "state_store_up",
	"waf_state_store_degraded":           "state_store_degraded",
	"waf_usage_unclean_starts_total":     "unclean_starts",
	"waf_usage_spool_pending_minutes":    "spool_pending_minutes",
	"waf_usage_send_failures_total":      "usage_send_failures",
	"waf_event_queue_depth":              "event_queue_depth",
}

func agents() {
	cfg, err := tlsx.Client(os.Getenv("SECRETS_DIR"), "agent", true)
	if err != nil {
		fail(err.Error())
	}
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
	out := []map[string]any{}
	for _, base := range strings.Split(os.Getenv("AGENT_ADMIN_URLS"), ",") {
		item := map[string]any{"admin": base, "reachable": false}
		resp, err := client.Get(base + "/metrics")
		if err == nil {
			item["reachable"] = resp.StatusCode == http.StatusOK
			lines := bufio.NewScanner(resp.Body)
			lines.Buffer(make([]byte, 0, 64<<10), 1<<20)
			for lines.Scan() {
				name, value, ok := strings.Cut(lines.Text(), " ")
				if !ok {
					continue
				}
				if key, wanted := agentMetrics[name]; wanted {
					if number, err := strconv.ParseFloat(value, 64); err == nil {
						item[key] = number
					}
				}
			}
			resp.Body.Close()
		}
		out = append(out, item)
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"agents": out})
}
