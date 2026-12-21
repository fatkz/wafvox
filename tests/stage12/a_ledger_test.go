package stage12

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/usagewire"
	"wafcore/tests/kit"
)

type eventItem struct {
	RouteID     string `json:"route_id"`
	Action      string `json:"action"`
	WouldAction string `json:"would_action"`
	Origin      string `json:"origin"`
	ReasonCode  string `json:"reason_code"`
	HTTPStatus  int    `json:"http_status"`
}

func eventList(t *testing.T, p *kit.Panel) []eventItem {
	t.Helper()
	reply := p.Do("GET", p.Org("/events?limit=200"), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("event list: %d %s", reply.Status, reply.Body)
	}
	var out struct {
		Items []eventItem `json:"items"`
	}
	kit.JSON(t, reply, &out)
	return out.Items
}

func TestTrafficTotalsReconcileWithOriginAndRefusalRecords(t *testing.T) {
	w := start(t)
	if fresh := usageSummary(t, w.lab.Panel, w.lab.Site); fresh.Totals.Requests != 0 || fresh.OpenGaps != 0 {
		t.Fatalf("a newly enrolled agent delivered counts or gaps from its previous identity: %+v", fresh)
	}
	minute := earlyInMinute()
	kit.ResetShopCounter(t)
	expect := func(what string, reply kit.Reply, status int) {
		t.Helper()
		if reply.Status != status {
			t.Fatalf("%s: status %d, want %d (%s)", what, reply.Status, status, reply.Body)
		}
	}
	for i := 0; i < 12; i++ {
		expect("allowed search", w.lab.Send("GET", "/search?q=pen&page="+string(rune('1'+i%9)), nil, nil), 200)
	}
	for i := 0; i < 4; i++ {
		expect("validation refusal", w.lab.Send("GET", "/search?q=pen&page=0", nil, nil), 400)
	}
	for i := 0; i < 3; i++ {
		expect("security refusal", w.lab.Send("GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil, nil), 403)
	}
	for i := 0; i < 2; i++ {
		expect("unknown route", w.lab.Send("GET", "/nowhere", nil, nil), 403)
	}
	for i := 0; i < 5; i++ {
		if got := postJSON(w.lab, "/feedback", map[string]any{"rating": 9}); got.Status/100 != 2 {
			t.Fatalf("observed feedback: status %d", got.Status)
		}
	}
	for i := 0; i < 2; i++ {
		if got := postJSON(w.lab, "/feedback", map[string]any{"rating": 4, "comment": "fine"}); got.Status/100 != 2 {
			t.Fatalf("plain feedback: status %d", got.Status)
		}
	}
	const sent, forwarded = 28, 19
	w.cut()
	w.drained()
	got := awaitRequests(t, w.lab.Panel, w.lab.Site, sent).Totals
	want := usagewire.Counts{Allowed: 14, Observed: 5, BlockedValidation: 4, BlockedSecurity: 3, BlockedPolicy: 2, Forwarded: forwarded}
	if got.Counts != want || got.Requests != sent || got.Blocked != 9 || got.OriginAttempts != forwarded {
		t.Fatalf("ledger totals = %+v, want %+v", got, want)
	}
	if got.Total.Count != sent || got.Upstream.Count != forwarded || got.Engine.Count == 0 || got.Total.P99MS <= 0 || got.Total.P50MS > got.Total.P99MS {
		t.Fatalf("latency histograms do not cover the traffic: total %+v upstream %+v engine %+v", got.Total, got.Upstream, got.Engine)
	}
	if origin := kit.ShopCounter(t).Total; origin != forwarded {
		t.Fatalf("the origin saw %d requests, the ledger says %d were forwarded", origin, forwarded)
	}
	deadline := time.Now().Add(20 * time.Second)
	var events []eventItem
	for time.Now().Before(deadline) {
		events = eventList(t, w.lab.Panel)
		if len(events) >= 14 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	kinds := map[string]int{}
	for _, event := range events {
		kinds[event.Action+" "+event.WouldAction+" "+event.Origin]++
	}
	if len(events) != 14 || kinds["block block validation"] != 4 || kinds["block block security"] != 3 || kinds["block block policy"] != 2 || kinds["allow block validation"] != 5 {
		t.Fatalf("refusal and observation records must match the ledger: %d events %v", len(events), kinds)
	}
	closed(minute)
	from, to := minute, minute.Add(time.Minute)
	seen := uint64(forwarded)
	match := reconcile(t, w.lab.Panel, w.lab.Site, from, to, &seen)
	if match.Verdict != "match" || len(match.Differences) != 0 || match.Ledger.Requests != sent {
		t.Fatalf("totals, refusal records and origin count agree, yet the verdict is %+v", match)
	}
	short := uint64(forwarded - 1)
	mismatch := reconcile(t, w.lab.Panel, w.lab.Site, from, to, &short)
	if mismatch.Verdict != "mismatch" || len(mismatch.Differences) != 1 || mismatch.Differences[0].Difference == 0 {
		t.Fatalf("a missing origin hit must be reported as a difference: %+v", mismatch)
	}
	open := reconcile(t, w.lab.Panel, w.lab.Site, to, to.Add(time.Minute), nil)
	if open.Verdict != "incomplete" || !open.cause("range_open") {
		t.Fatalf("a range that is still open must not be reconciled: %+v", open)
	}
}

func TestSecondDeliveryIsCountedOnceAndGapsStayVisible(t *testing.T) {
	x := newTenant(t, "Ledger One", "ledger-"+strings.ToLower(kit.Token(6))+".example")
	at := time.Now().UTC().Add(-5 * time.Minute)
	epoch := newEpoch()
	first := minuteRecord(epoch, 1, at, usagewire.Counts{Allowed: 40, BlockedSecurity: 2, Forwarded: 40})
	reply, err := x.send(t, first)
	if err != nil || reply.Accepted != 1 || reply.Duplicates != 0 || len(reply.Gaps) != 0 {
		t.Fatalf("first delivery: %+v %v", reply, err)
	}
	before := usageSummary(t, x.panel, x.site).Totals
	if before.Requests != 42 || before.Forwarded != 40 {
		t.Fatalf("ledger after the first delivery: %+v", before)
	}
	for i := 0; i < 3; i++ {
		again, err := x.send(t, first)
		if err != nil || again.Accepted != 0 || again.Duplicates != 1 {
			t.Fatalf("delivery %d of the same record: %+v %v", i+2, again, err)
		}
	}
	if after := usageSummary(t, x.panel, x.site).Totals; after.Counts != before.Counts || after.Requests != before.Requests || after.Records != before.Records {
		t.Fatalf("a repeated delivery changed the ledger: %+v -> %+v", before, after)
	}
	altered := minuteRecord(epoch, 1, at, usagewire.Counts{Allowed: 400, Forwarded: 400})
	_, err = x.send(t, altered)
	var refused *agentlink.Rejected
	if !errors.As(err, &refused) || refused.Status != http.StatusConflict {
		t.Fatalf("a different record under a delivered sequence number must be refused with 409, got %v", err)
	}
	if after := usageSummary(t, x.panel, x.site).Totals; after.Counts != before.Counts {
		t.Fatalf("a refused record changed the ledger: %+v", after)
	}
	third := minuteRecord(epoch, 3, at.Add(2*time.Minute), usagewire.Counts{Allowed: 5, Forwarded: 5})
	gapped, err := x.send(t, third)
	if err != nil || gapped.Accepted != 1 || len(gapped.Gaps) != 1 || gapped.Gaps[0].From != 2 || gapped.Gaps[0].To != 2 {
		t.Fatalf("a skipped sequence number must be reported as a gap: %+v %v", gapped, err)
	}
	if view := usageSummary(t, x.panel, x.site); view.OpenGaps != 1 || view.Complete {
		t.Fatalf("an open gap must be visible in the summary: %+v", view)
	}
	from := at.Truncate(time.Minute)
	verdict := reconcile(t, x.panel, x.site, from, from.Add(4*time.Minute), nil)
	if verdict.Verdict != "incomplete" || !verdict.cause("open_gap") {
		t.Fatalf("a range with an open gap must never be reported as matching: %+v", verdict)
	}
	second := minuteRecord(epoch, 2, at.Add(time.Minute), usagewire.Counts{Allowed: 7, Forwarded: 7})
	filled, err := x.send(t, second)
	if err != nil || filled.Accepted != 1 || len(filled.Gaps) != 0 {
		t.Fatalf("the late record must close the gap: %+v %v", filled, err)
	}
	final := usageSummary(t, x.panel, x.site)
	if final.OpenGaps != 0 || final.Totals.Requests != 42+5+7 {
		t.Fatalf("ledger after out-of-order delivery: %+v", final)
	}
}

func TestLedgersOfTwoOrganisationsNeverMix(t *testing.T) {
	host := "shared-" + strings.ToLower(kit.Token(6)) + ".example"
	one, two := newTenant(t, "Shared Name", host), newTenant(t, "Shared Name", "b-"+host)
	at := time.Now().UTC().Add(-4 * time.Minute)
	if _, err := one.send(t, minuteRecord(newEpoch(), 1, at, usagewire.Counts{Allowed: 11, Forwarded: 11})); err != nil {
		t.Fatal(err)
	}
	if _, err := two.send(t, minuteRecord(newEpoch(), 1, at, usagewire.Counts{Allowed: 3, BlockedValidation: 4, Forwarded: 3})); err != nil {
		t.Fatal(err)
	}
	if got := usageSummary(t, one.panel, one.site).Totals; got.Requests != 11 {
		t.Fatalf("first organisation: %+v", got)
	}
	if got := usageSummary(t, two.panel, two.site).Totals; got.Requests != 7 || got.BlockedValidation != 4 {
		t.Fatalf("second organisation: %+v", got)
	}
	foreign := two.panel.Do("GET", two.panel.Org("/usage/summary?period=hour&site="+one.site), nil)
	var view summary
	if foreign.Status == http.StatusOK {
		kit.JSON(t, foreign, &view)
	}
	if foreign.Status == http.StatusOK && view.Totals.Requests != 0 {
		t.Fatalf("an organisation read another organisation's site totals: %s", foreign.Body)
	}
	crossed := two.panel.Do("GET", "/api/v1/orgs/"+one.panel.OrgID+"/usage/summary?period=hour", nil)
	if crossed.Status == http.StatusOK {
		t.Fatalf("a member of another organisation read the ledger: %s", crossed.Body)
	}
	body := map[string]any{"site_id": one.site, "from": at.Truncate(time.Minute).Format(time.RFC3339), "to": at.Truncate(time.Minute).Add(time.Minute).Format(time.RFC3339)}
	if reply := two.panel.Do("POST", two.panel.Org("/usage/reconcile"), body); reply.Status == http.StatusOK {
		t.Fatalf("an organisation reconciled another organisation's site: %s", reply.Body)
	}
}
