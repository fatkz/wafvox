package events

import (
	"context"
	"strconv"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func refusal(request string, at time.Time) map[string]any {
	return with(sample(request, at), "action", "block", "would_action", "block", "origin", "validation", "severity", "LOW", "reason_code", "NOTE_LENGTH", "field", "body.note", "http_status", 400)
}

func TestRefusalCanBeDisputedOnceAndIsCounted(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("dispute")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	owner := coretest.Login(t, app, h, tenant.UserID)
	now := app.Now()
	mustIngest(t, h, agent, refusal(requestID(0), now.Add(-2*time.Minute)), refusal(requestID(1), now.Add(-time.Minute)), sample(requestID(2), now))
	items := list(t, owner, tenant.OrgID, "limit=10").Items
	byRequest := map[string]int64{}
	for _, item := range items {
		byRequest[item.RequestID] = item.ID
	}
	path := func(id int64) string {
		return "/api/v1/orgs/" + tenant.OrgID + "/events/" + strconv.FormatInt(id, 10)
	}
	allowed := owner.Do("POST", path(byRequest[requestID(2)])+"/dispute", map[string]any{})
	if allowed.Status != 409 || allowed.Code() != "EVENT_NOT_A_REFUSAL" {
		t.Fatalf("an allowed request cannot be disputed as a wrong refusal: %d %s", allowed.Status, allowed.Body)
	}
	unknown := owner.Do("POST", path(1<<40)+"/dispute", map[string]any{})
	if unknown.Status != 404 || unknown.Code() != "EVENT_UNKNOWN" {
		t.Fatalf("unknown event: %d %s", unknown.Status, unknown.Body)
	}
	long := owner.Do("POST", path(byRequest[requestID(0)])+"/dispute", map[string]any{"note": string(make([]byte, 600))})
	if long.Status != 400 || long.Code() != "NOTE_INVALID" {
		t.Fatalf("an over-long note must be refused: %d %s", long.Status, long.Body)
	}
	first := owner.Do("POST", path(byRequest[requestID(0)])+"/dispute", map[string]any{"note": "customer could not submit a normal note"})
	if first.Status != 201 {
		t.Fatalf("dispute: %d %s", first.Status, first.Body)
	}
	again := owner.Do("POST", path(byRequest[requestID(0)])+"/dispute", map[string]any{"note": "second click"})
	if again.Status != 200 {
		t.Fatalf("a repeated dispute must be accepted without a second record: %d %s", again.Status, again.Body)
	}
	if got := audits(t, app, tenant, "event.dispute"); len(got) != 1 {
		t.Fatalf("want one audit record for one dispute, got %d", len(got))
	}
	detail := owner.Do("GET", path(byRequest[requestID(0)]), nil)
	var view struct {
		Event   eventView `json:"event"`
		Dispute *struct {
			Note string    `json:"note"`
			By   string    `json:"by"`
			At   time.Time `json:"at"`
		} `json:"dispute"`
	}
	detail.JSON(t, &view)
	if detail.Status != 200 || view.Event.RequestID != requestID(0) || view.Dispute == nil || view.Dispute.Note != "customer could not submit a normal note" || view.Dispute.By != tenant.UserID {
		t.Fatalf("event detail: %d %s", detail.Status, detail.Body)
	}
	plain := owner.Do("GET", path(byRequest[requestID(1)]), nil)
	plain.JSON(t, &view)
	if plain.Status != 200 || view.Dispute != nil && view.Event.RequestID == requestID(1) && view.Dispute.Note != "" {
		t.Fatalf("an undisputed event must show no dispute: %s", plain.Body)
	}
	counts, err := DisputeCounts(context.Background(), app, tenant.OrgID, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(counts) != 1 || counts[0].SiteID != site.SiteID || counts[0].RouteID != sharedRoute || counts[0].Count != 1 || counts[0].Last.IsZero() {
		t.Fatalf("dispute counts: %+v", counts)
	}
	old, err := DisputeCounts(context.Background(), app, tenant.OrgID, now.Add(time.Hour))
	if err != nil || len(old) != 0 {
		t.Fatalf("a window that starts later must be empty: %+v %v", old, err)
	}
}

func TestDisputesStayInsideTheOrganisationAndNeedTheRightRole(t *testing.T) {
	app, _, h := setup(t, 0)
	one, two := coretest.NewTenant(t, app), coretest.NewTenant(t, app)
	siteOne := coretest.NewSite(t, app, one, coretest.Unique("d-one")+".example")
	siteTwo := coretest.NewSite(t, app, two, coretest.Unique("d-two")+".example")
	agentOne, agentTwo := coretest.NewAgent(t, app, one, siteOne), coretest.NewAgent(t, app, two, siteTwo)
	now := app.Now()
	mustIngest(t, h, agentOne, refusal(requestID(0), now))
	mustIngest(t, h, agentTwo, refusal(requestID(0), now))
	ownerOne, ownerTwo := coretest.Login(t, app, h, one.UserID), coretest.Login(t, app, h, two.UserID)
	target := list(t, ownerOne, one.OrgID, "limit=5").Items[0].ID
	foreign := ownerTwo.Do("POST", "/api/v1/orgs/"+two.OrgID+"/events/"+strconv.FormatInt(target, 10)+"/dispute", map[string]any{})
	if foreign.Status != 404 {
		t.Fatalf("an event of another organisation was reachable: %d %s", foreign.Status, foreign.Body)
	}
	crossed := ownerTwo.Do("POST", "/api/v1/orgs/"+one.OrgID+"/events/"+strconv.FormatInt(target, 10)+"/dispute", map[string]any{})
	if crossed.Status != 404 && crossed.Status != 403 {
		t.Fatalf("a member of another organisation disputed an event: %d %s", crossed.Status, crossed.Body)
	}
	reader := coretest.Login(t, app, h, coretest.NewMember(t, app, one, core.RoleReadOnly).UserID)
	denied := reader.Do("POST", "/api/v1/orgs/"+one.OrgID+"/events/"+strconv.FormatInt(target, 10)+"/dispute", map[string]any{})
	if denied.Status != 403 {
		t.Fatalf("a read-only member disputed an event: %d %s", denied.Status, denied.Body)
	}
	analyst := coretest.Login(t, app, h, coretest.NewMember(t, app, one, core.RoleAnalyst).UserID)
	if ok := analyst.Do("POST", "/api/v1/orgs/"+one.OrgID+"/events/"+strconv.FormatInt(target, 10)+"/dispute", map[string]any{}); ok.Status != 201 {
		t.Fatalf("an analyst must be able to dispute a refusal: %d %s", ok.Status, ok.Body)
	}
	counts, err := DisputeCounts(context.Background(), app, two.OrgID, now.Add(-time.Hour))
	if err != nil || len(counts) != 0 {
		t.Fatalf("the other organisation sees disputes it does not own: %+v %v", counts, err)
	}
}
