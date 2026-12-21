package usage

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"wafcore/internal/control/core"
)

func TestTrafficSeriesCarriesRestrictionRefusals(t *testing.T) {
	h := newHarness(t)
	start := h.minuteAt(30)
	h.traffic(orgA, siteOne, agent1, newEpoch(), 1, start, 3, steady)
	h.traffic(orgB, siteOne, agent1, newEpoch(), 1, start, 3, mix{Allowed: 9, Restriction: 4})
	site := h.serve()
	query := url.Values{"from": {start.Format(time.RFC3339)}, "to": {start.Add(4 * time.Minute).Format(time.RFC3339)}}.Encode()
	read := func(org, path string, into any) {
		t.Helper()
		got := site.call(http.MethodGet, "/api/v1/orgs/"+org+path+"?"+query, org, core.RoleReadOnly, "")
		if got.status != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, got.status, got.body)
		}
		if err := json.Unmarshal(got.body, into); err != nil {
			t.Fatalf("GET %s is not JSON: %s", path, got.body)
		}
	}
	var series struct {
		Points []map[string]any `json:"points"`
	}
	read(orgA, "/traffic/series", &series)
	if len(series.Points) != 4 {
		t.Fatalf("series points: %+v", series.Points)
	}
	for index, point := range series.Points {
		value, present := point["restriction_rejected"].(float64)
		want := 1.0
		if index == 3 {
			want = 0
		}
		if !present || value != want || point["blocked"].(float64) < value {
			t.Fatalf("point %d: %+v", index, point)
		}
	}
	var summary map[string]any
	read(orgA, "/traffic/summary", &summary)
	if summary["restriction_rejected"] != 3.0 {
		t.Fatalf("summary figure: %+v", summary)
	}
	read(orgB, "/traffic/series", &series)
	if series.Points[0]["restriction_rejected"] != 4.0 || series.Points[0]["blocked"] != 4.0 {
		t.Fatalf("series of the other organisation: %+v", series.Points[0])
	}
}
