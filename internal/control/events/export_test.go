package events

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/coretest"
)

func TestNeutraliseFormulaCells(t *testing.T) {
	for in, want := range map[string]string{"": "", "abc": "abc", "=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@x": "'@x", "\tx": "'\tx", "\rx": "'\rx", "a=b": "a=b", "203.0.113.1": "203.0.113.1"} {
		if got := neutralise(in); got != want {
			t.Fatalf("for %q expected %q, got %q", in, want, got)
		}
	}
}

func TestExportLimitsAndFormulaInjection(t *testing.T) {
	app, clock, h := setup(t, 4)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("export")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	owner := coretest.Login(t, app, h, tenant.UserID)
	now := app.Now()
	mustIngest(t, h, agent,
		with(sample(requestID(1), now.Add(-4*time.Minute)), "route_id", `=HYPERLINK("http://evil.example","click")`, "rule_id", "@SUM(A1:A9)", "field", "+cmd|' /C calc'!A0", "policy_version", "-2+3"),
		with(sample(requestID(2), now.Add(-3*time.Minute)), "route_id", `a,"b";c`, "field", "no line break, has comma"),
		sample("-leading-id-0001", now.Add(-2*time.Minute)),
		sample(requestID(4), now.Add(-time.Minute)),
		sample(requestID(5), now),
	)
	path := "/api/v1/orgs/" + tenant.OrgID + "/exports"
	stamp := func(at time.Time) string { return at.Format(time.RFC3339) }
	bad := map[string]struct {
		body map[string]any
		code string
	}{
		"32-day range":         {map[string]any{"from": stamp(now.Add(-31*24*time.Hour - time.Second)), "to": stamp(now), "format": "csv"}, "EXPORT_RANGE_INVALID"},
		"reversed range":       {map[string]any{"from": stamp(now), "to": stamp(now.Add(-time.Hour)), "format": "csv"}, "EXPORT_RANGE_INVALID"},
		"empty range":          {map[string]any{"from": stamp(now), "to": stamp(now), "format": "csv"}, "EXPORT_RANGE_INVALID"},
		"missing end":          {map[string]any{"from": stamp(now), "format": "csv"}, "EXPORT_RANGE_INVALID"},
		"malformed start":      {map[string]any{"from": "yesterday", "to": stamp(now), "format": "csv"}, "EXPORT_RANGE_INVALID"},
		"unknown format":       {map[string]any{"from": stamp(now.Add(-time.Hour)), "to": stamp(now), "format": "xlsx"}, "EXPORT_FORMAT_INVALID"},
		"missing format":       {map[string]any{"from": stamp(now.Add(-time.Hour)), "to": stamp(now)}, "EXPORT_FORMAT_INVALID"},
		"invalid environment":  {map[string]any{"from": stamp(now.Add(-time.Hour)), "to": stamp(now), "format": "csv", "environment": "x"}, "FILTER_INVALID"},
		"organization in body": {map[string]any{"from": stamp(now.Add(-time.Hour)), "to": stamp(now), "format": "csv", "org_id": tenant.OrgID}, "JSON_INVALID"},
		"row limit in body":    {map[string]any{"from": stamp(now.Add(-time.Hour)), "to": stamp(now), "format": "csv", "limit": 1}, "JSON_INVALID"},
	}
	for name, c := range bad {
		if got := owner.Do("POST", path, c.body); got.Status != 400 || got.Code() != c.code {
			t.Fatalf("%s: %d %s", name, got.Status, got.Body)
		}
	}
	if got := owner.Do("POST", path, map[string]any{"from": stamp(now.Add(-time.Hour)), "to": stamp(now.Add(time.Hour)), "format": "csv"}); got.Status != 409 || got.Code() != "EXPORT_TOO_LARGE" {
		t.Fatalf("export exceeding the limit: %d %s", got.Status, got.Body)
	}
	if rows := audits(t, app, tenant, "event.export"); len(rows) != 0 {
		t.Fatalf("failed export left an audit record: %+v", rows)
	}
	if got := owner.Do("POST", path, map[string]any{"from": stamp(now.Add(-31 * 24 * time.Hour)), "to": stamp(now), "format": "ndjson"}); got.Status != 201 {
		t.Fatalf("31-day range was rejected: %d %s", got.Status, got.Body)
	}

	got := owner.Do("POST", path, map[string]any{"from": stamp(now.Add(-time.Hour)), "to": stamp(now), "format": "csv"})
	var created exportResult
	got.JSON(t, &created)
	if got.Status != 201 || created.RowCount != 4 || !created.ExpiresAt.Equal(now.Add(24*time.Hour)) || strings.Contains(string(got.Body), "HYPERLINK") {
		t.Fatalf("export response: %d %s", got.Status, got.Body)
	}
	file := owner.Do("GET", path+"/"+created.ID, nil)
	if file.Status != 200 || file.Header.Get("Content-Type") != "text/csv; charset=utf-8" || file.Header.Get("Cache-Control") != "no-store" ||
		file.Header.Get("Content-Disposition") != `attachment; filename="events-`+created.ID+`.csv"` || file.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("download headers: %d %v", file.Status, file.Header)
	}
	records, err := csv.NewReader(bytes.NewReader(file.Body)).ReadAll()
	if err != nil || len(records) != 5 {
		t.Fatalf("could not read CSV: %v %d", err, len(records))
	}
	column := map[string]int{}
	for i, name := range records[0] {
		column[name] = i
	}
	if len(records[0]) != len(csvHeader) {
		t.Fatalf("header row: %v", records[0])
	}
	first, second, third := records[1], records[2], records[3]
	if first[column["route_id"]] != `'=HYPERLINK("http://evil.example","click")` || first[column["rule_id"]] != "'@SUM(A1:A9)" || first[column["field"]] != "'+cmd|' /C calc'!A0" || first[column["policy_version"]] != "'-2+3" {
		t.Fatalf("formula cells were not neutralized: %v", first)
	}
	if second[column["route_id"]] != `a,"b";c` || second[column["field"]] != "no line break, has comma" || third[column["request_id"]] != "'-leading-id-0001" || third[column["decision_id"]] != "dec--leading-id-0001" {
		t.Fatalf("CSV round trip was broken: %v %v", second, third)
	}
	for _, record := range records[1:] {
		if len(record) != len(csvHeader) {
			t.Fatalf("column count: %v", record)
		}
		for _, cell := range record {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
				t.Fatalf("dangerous cell: %q", cell)
			}
		}
	}
	if first[column["client_address"]] != sharedClient || first[column["http_status"]] != "200" || first[column["agent_id"]] != agent.AgentID {
		t.Fatalf("CSV fields: %v", first)
	}

	ndjson := owner.Do("POST", path, map[string]any{"from": stamp(now.Add(-150 * time.Second)), "to": stamp(now.Add(time.Second)), "format": "ndjson"})
	var small exportResult
	ndjson.JSON(t, &small)
	file = owner.Do("GET", path+"/"+small.ID, nil)
	if small.RowCount != 3 || file.Header.Get("Content-Type") != "application/x-ndjson" || !strings.HasSuffix(file.Header.Get("Content-Disposition"), `.ndjson"`) || bytes.Count(file.Body, []byte("\n")) != 3 {
		t.Fatalf("NDJSON download: %d %v %s", small.RowCount, file.Header, file.Body)
	}

	rows := audits(t, app, tenant, "event.export")
	if len(rows) != 3 || rows[1].ActorType != "user" || rows[1].ActorID != tenant.UserID {
		t.Fatalf("audit records: %+v", rows)
	}
	summary := compact(rows[1].Summary)
	if !strings.Contains(summary, `"row_count":4`) || !strings.Contains(summary, `"format":"csv"`) || !strings.Contains(summary, `"from":`) || !strings.Contains(summary, `"to":`) {
		t.Fatalf("audit summary is incomplete: %s", rows[1].Summary)
	}
	for _, leaked := range []string{"HYPERLINK", requestID(1), sharedClient, sharedSubject, "content"} {
		if strings.Contains(rows[1].Summary, leaked) {
			t.Fatalf("audit summary carries content: %s", rows[1].Summary)
		}
	}

	for _, id := range []string{"00000000-0000-4000-8000-000000000000", "invalid", strings.ToUpper(created.ID)} {
		if got := owner.Do("GET", path+"/"+id, nil); got.Status != 404 {
			t.Fatalf("unknown export %q: %d", id, got.Status)
		}
	}
	clock.Advance(24*time.Hour - time.Second)
	owner = coretest.Login(t, app, h, tenant.UserID)
	if got := owner.Do("GET", path+"/"+created.ID, nil); got.Status != 200 {
		t.Fatalf("could not download before expiry: %d", got.Status)
	}
	clock.Advance(time.Second)
	if got := owner.Do("GET", path+"/"+created.ID, nil); got.Status != 404 || got.Code() != "EXPORT_UNKNOWN" || bytes.Contains(got.Body, []byte("HYPERLINK")) {
		t.Fatalf("expired export: %d %s", got.Status, got.Body)
	}
}
