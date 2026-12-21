package stage17

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
)

func analyticsPublish(t *testing.T, lab *kit.Lab) {
	t.Helper()
	search := map[string]any{"id": "search-v1", "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject", "query": []map[string]any{
		{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}},
		{"name": "page", "type": "integer", "minimum": 1, "maximum": 100},
	}}
	var draft struct {
		Revision int64 `json:"revision"`
	}
	kit.JSON(t, lab.Panel.Do("GET", lab.Policy("/draft"), nil), &draft)
	if saved := lab.Panel.Do("PUT", lab.Policy("/draft/routes/search-v1"), map[string]any{"revision": draft.Revision, "route": search}); saved.Status != http.StatusOK {
		t.Fatalf("could not save the route: %d %s", saved.Status, saved.Body)
	}
	probe := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/product"), probe); reply.Status != http.StatusOK {
		t.Fatalf("saving the policy test: %d %s", reply.Status, reply.Body)
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "analytics test"})
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	kit.JSON(t, built, &version)
	if built.Status != http.StatusCreated {
		t.Fatalf("version: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		if reply := lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body); reply.Status != http.StatusOK {
			t.Fatalf("%s: %d %s", step.name, reply.Status, reply.Body)
		}
	}
	lab.Running(version.Label)
}

func analyticsCut(t *testing.T, lab *kit.Lab) {
	t.Helper()
	if reply := lab.Admin("POST", "/__test/usage/cut", nil); reply.Status != http.StatusNoContent {
		t.Fatalf("could not cut the usage minute: %d %s", reply.Status, reply.Body)
	}
	deadline := time.Now().Add(30 * time.Second)
	last := ""
	for time.Now().Before(deadline) {
		reply := lab.Admin("GET", "/internal/v1/usage", nil)
		var stats struct {
			Pending *int `json:"pending"`
		}
		last = string(reply.Body)
		if reply.Status == http.StatusOK && json.Unmarshal(reply.Body, &stats) == nil && stats.Pending != nil && *stats.Pending == 0 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("the agent still holds undelivered usage records: %s", last)
}

func analyticsMinute() time.Time {
	now := time.Now().UTC()
	if now.Second() > 35 {
		time.Sleep(time.Duration(61-now.Second()) * time.Second)
		now = time.Now().UTC()
	}
	return now.Truncate(time.Minute)
}

func analyticsWindow(from, to time.Time, site string) string {
	values := url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}}
	if site != "" {
		values.Set("site", site)
	}
	return values.Encode()
}

func analyticsGet(t *testing.T, p *kit.Panel, path string, into any) kit.Reply {
	t.Helper()
	reply := p.Do("GET", p.Org(path), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, reply.Status, reply.Body)
	}
	if into != nil {
		kit.JSON(t, reply, into)
	}
	return reply
}

type analyticsFigures struct {
	Requests           uint64  `json:"requests"`
	Refusals           uint64  `json:"refusals"`
	RefusalRate        float64 `json:"refusal_rate"`
	Allowed            uint64  `json:"allowed"`
	Observed           uint64  `json:"observed"`
	BlockedValidation  uint64  `json:"blocked_validation"`
	BlockedSecurity    uint64  `json:"blocked_security"`
	BlockedPolicy      uint64  `json:"blocked_policy"`
	BlockedRestriction uint64  `json:"blocked_restriction"`
	Unavailable        uint64  `json:"unavailable"`
}

type analyticsBreakdown struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Items []struct {
		analyticsFigures
		Key     string            `json:"key"`
		SiteID  *string           `json:"site_id"`
		RouteID *string           `json:"route_id"`
		Filters map[string]string `json:"filters"`
	} `json:"items"`
	Unlisted analyticsFigures `json:"unlisted"`
	Totals   analyticsFigures `json:"totals"`
	State    struct {
		Settled  bool `json:"settled"`
		Complete bool `json:"complete"`
		OpenGaps int  `json:"open_gaps"`
	} `json:"state"`
}

type analyticsTable struct {
	Items []struct {
		Key           string            `json:"key"`
		ReasonCode    string            `json:"reason_code"`
		Origin        string            `json:"origin"`
		Family        string            `json:"family"`
		ClientAddress string            `json:"client_address"`
		Refusals      uint64            `json:"refusals"`
		Filters       map[string]string `json:"filters"`
	} `json:"items"`
	Totals struct {
		Refusals   uint64 `json:"refusals"`
		Security   uint64 `json:"security"`
		Validation uint64 `json:"validation"`
		Sources    uint64 `json:"sources"`
	} `json:"totals"`
}

type analyticsSeries struct {
	Current struct {
		From   string `json:"from"`
		Points []struct {
			At string `json:"at"`
			analyticsFigures
		} `json:"points"`
		Totals analyticsFigures `json:"totals"`
	} `json:"current"`
	Previous *struct {
		From   string           `json:"from"`
		To     string           `json:"to"`
		Totals analyticsFigures `json:"totals"`
	} `json:"previous"`
	Deltas map[string]struct {
		Current  float64 `json:"current"`
		Previous float64 `json:"previous"`
		Change   float64 `json:"change"`
	} `json:"deltas"`
}

func TestAnalyticsMatchTheLedgerAndTheRefusalRecordsThroughTheLab(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	lab.ResetEnforcement()
	t.Cleanup(lab.ResetEnforcement)
	analyticsPublish(t, lab)
	analyticsCut(t, lab)
	minute := analyticsMinute()
	expect := func(what string, reply kit.Reply, status int) {
		t.Helper()
		if reply.Status != status {
			t.Fatalf("%s: status %d, want %d (%s)", what, reply.Status, status, reply.Body)
		}
	}
	for i := range 6 {
		expect("allowed search", lab.Send("GET", "/search?q=pen&page="+string(rune('1'+i)), nil, nil), http.StatusOK)
	}
	for range 4 {
		expect("validation refusal", lab.Send("GET", "/search?q=pen&page=0", nil, nil), http.StatusBadRequest)
	}
	for range 3 {
		expect("rule set refusal", lab.Send("GET", "/search?q="+url.QueryEscape("1' UNION SELECT password FROM users--"), nil, nil), http.StatusForbidden)
	}
	for range 2 {
		expect("field rule refusal", lab.Send("GET", "/search?q="+url.QueryEscape("<script>alert(1)</script>"), nil, nil), http.StatusForbidden)
	}
	if time.Now().UTC().Truncate(time.Minute) != minute {
		t.Fatalf("the traffic left the minute it was meant for")
	}
	analyticsCut(t, lab)
	if wait := time.Until(minute.Add(time.Minute + 6*time.Second)); wait > 0 {
		time.Sleep(wait)
	}
	from, to := minute, minute.Add(time.Minute)
	window := analyticsWindow(from, to, lab.Site)

	var outcomes analyticsBreakdown
	deadline := time.Now().Add(30 * time.Second)
	for {
		analyticsGet(t, lab.Panel, "/analytics/breakdown?dimension=outcome&"+window, &outcomes)
		if outcomes.Totals.Requests >= 15 || time.Now().After(deadline) {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if outcomes.Totals.Requests != 15 || outcomes.Totals.Refusals != 9 || outcomes.Totals.Allowed != 6 || outcomes.Totals.BlockedValidation != 4 || outcomes.Totals.BlockedSecurity != 5 || outcomes.From != from.Format(time.RFC3339) {
		t.Fatalf("outcome breakdown: %+v", outcomes)
	}
	var summary struct {
		Totals struct {
			Requests          uint64 `json:"requests"`
			Blocked           uint64 `json:"blocked"`
			Allowed           uint64 `json:"allowed"`
			BlockedValidation uint64 `json:"blocked_validation"`
			BlockedSecurity   uint64 `json:"blocked_security"`
		} `json:"totals"`
	}
	analyticsGet(t, lab.Panel, "/usage/summary?granularity=minute&"+window, &summary)
	if summary.Totals.Requests != outcomes.Totals.Requests || summary.Totals.Blocked != outcomes.Totals.Refusals || summary.Totals.BlockedSecurity != outcomes.Totals.BlockedSecurity ||
		summary.Totals.BlockedValidation != outcomes.Totals.BlockedValidation || summary.Totals.Allowed != outcomes.Totals.Allowed {
		t.Fatalf("analytics %+v differ from the usage summary %+v", outcomes.Totals, summary.Totals)
	}
	var routes analyticsBreakdown
	analyticsGet(t, lab.Panel, "/analytics/breakdown?dimension=route&"+window, &routes)
	if len(routes.Items) != 1 || *routes.Items[0].RouteID != "search-v1" || routes.Items[0].Requests != 15 || routes.Items[0].Refusals != 9 || routes.Unlisted.Requests != 0 ||
		routes.Items[0].Filters["route_id"] != "search-v1" || routes.Items[0].Filters["site"] != lab.Site {
		t.Fatalf("route breakdown: %+v", routes)
	}
	var sites analyticsBreakdown
	analyticsGet(t, lab.Panel, "/analytics/breakdown?dimension=site&"+window, &sites)
	if len(sites.Items) != 1 || *sites.Items[0].SiteID != lab.Site || sites.Items[0].Requests != 15 || !sites.State.Settled {
		t.Fatalf("site breakdown: %+v", sites)
	}

	var families analyticsTable
	deadline = time.Now().Add(20 * time.Second)
	for {
		analyticsGet(t, lab.Panel, "/analytics/refusals/family?"+window, &families)
		if families.Totals.Refusals >= 9 || time.Now().After(deadline) {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	found := map[string]uint64{}
	for _, item := range families.Items {
		found[item.Family] = item.Refusals
	}
	if families.Totals.Refusals != 9 || families.Totals.Security != 5 || families.Totals.Validation != 4 || len(found) != 3 || found["contract"] != 4 || found["sql_injection"] != 3 || found["security_other"] != 2 {
		t.Fatalf("rule families: %+v", families)
	}
	var reasons analyticsTable
	analyticsGet(t, lab.Panel, "/analytics/refusals/reason?"+window, &reasons)
	byReason := map[string]uint64{}
	for _, item := range reasons.Items {
		byReason[item.ReasonCode+"/"+item.Origin] = item.Refusals
	}
	if byReason["SECURITY_SQLI/security"] != 3 || byReason["SECURITY_XSS/security"] != 2 || reasons.Totals.Refusals != 9 {
		t.Fatalf("refusal reasons: %+v", reasons)
	}
	var events struct {
		Items []struct {
			ClientAddress string `json:"client_address"`
			Action        string `json:"action"`
		} `json:"items"`
	}
	analyticsGet(t, lab.Panel, "/events?limit=200&"+window, &events)
	address := ""
	for _, item := range events.Items {
		if item.Action != "allow" {
			address = item.ClientAddress
		}
	}
	var sources analyticsTable
	analyticsGet(t, lab.Panel, "/analytics/refusals/source?"+window, &sources)
	if address == "" || len(sources.Items) != 1 || sources.Items[0].ClientAddress != address || sources.Items[0].Refusals != 9 || sources.Items[0].Filters["client_address"] != address {
		t.Fatalf("refusal sources must show the address as the event list does (%q): %+v", address, sources)
	}

	var series analyticsSeries
	analyticsGet(t, lab.Panel, "/analytics/series?step=minute&compare=true&"+window, &series)
	if len(series.Current.Points) != 1 || series.Current.Totals.Requests != 15 || series.Previous == nil ||
		series.Previous.From != from.Add(-time.Minute).Format(time.RFC3339) || series.Previous.To != from.Format(time.RFC3339) {
		t.Fatalf("series with comparison: %+v", series)
	}
	if delta := series.Deltas["requests"]; delta.Current != 15 || delta.Previous != float64(series.Previous.Totals.Requests) || delta.Change != 15-float64(series.Previous.Totals.Requests) {
		t.Fatalf("requests delta: %+v", delta)
	}

	exported := lab.Panel.Do("GET", lab.Panel.Org("/analytics/refusals/family?format=csv&"+window), nil)
	if exported.Status != http.StatusOK || !strings.HasPrefix(exported.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("family csv: %d %s", exported.Status, exported.Body)
	}
	rows, err := csv.NewReader(bytes.NewReader(exported.Body)).ReadAll()
	if err != nil || len(rows) != 4 || rows[0][0] != "family" || rows[0][2] != "refusals" {
		t.Fatalf("family csv is not well formed: %v %q", err, exported.Body)
	}
	for _, row := range rows[1:] {
		if len(row) != len(rows[0]) {
			t.Fatalf("csv row width: %v", rows)
		}
	}

	other := kit.SignUp(t, "Analytics Other "+kit.Token(4))
	var theirs analyticsBreakdown
	analyticsGet(t, other, "/analytics/breakdown?dimension=route&"+analyticsWindow(from, to, ""), &theirs)
	if theirs.Totals.Requests != 0 || len(theirs.Items) != 0 {
		t.Fatalf("another organisation sees analytics it does not own: %+v", theirs)
	}
	var none analyticsTable
	analyticsGet(t, other, "/analytics/refusals/source?"+analyticsWindow(from, to, ""), &none)
	if none.Totals.Refusals != 0 || len(none.Items) != 0 {
		t.Fatalf("another organisation sees refusal sources it does not own: %+v", none)
	}
	foreign := other.Do("GET", "/api/v1/orgs/"+lab.Panel.OrgID+"/analytics/breakdown?dimension=route&"+window, nil)
	if foreign.Status == http.StatusOK {
		t.Fatalf("another organisation read this organisation's analytics: %s", foreign.Body)
	}
}
