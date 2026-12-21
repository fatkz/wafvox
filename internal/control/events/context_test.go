package events

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestEventContextLinksStoredRecords(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("context")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	owner := coretest.Login(t, app, h, tenant.UserID)
	base := app.Now().Add(-time.Hour)
	mustIngest(t, h, agent,
		sample(requestID(1), base.Add(-2*time.Hour)),
		sample(requestID(2), base.Add(-3*time.Minute)),
		sample(requestID(3), base.Add(-2*time.Minute)),
		with(lengthRefusal(requestID(4), base), "policy_version", "rev-1", "route_id", sharedRoute),
		with(sample(requestID(5), base.Add(time.Minute)), "client_address", "198.51.100.50"),
		with(sample(requestID(6), base.Add(2*time.Minute)), "session_ref", otherSession, "client_address", "198.51.100.77"),
		with(sample(requestID(7), base.Add(3*time.Minute)), "session_ref", ""),
		with(lengthRefusal(requestID(8), base.Add(4*time.Minute)), "policy_version", "rev-9", "route_id", "legacy", "session_ref", "", "client_address", ""),
	)
	target := eventByRequest(t, owner, tenant.OrgID, requestID(4))
	ctx := context.Background()
	err := app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE waf.agents SET version = '1.4.2', health = 'ok', policy_version = 'rev-2', last_seen_at = $2 WHERE id = $1", agent.AgentID, app.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	decided := seedVersion(t, app, tenant, site, 1, "superseded", false, sharedRoute)
	running := seedVersion(t, app, tenant, site, 2, "active", true, sharedRoute, "search")
	byEvent := seedRestriction(t, app, tenant, site, "198.51.100.9", "active", strconv.FormatInt(target.ID, 10), base.Add(5*time.Minute), app.Now().Add(20*time.Minute))
	byAddress := seedRestriction(t, app, tenant, site, sharedClient, "revoked", "", base.Add(10*time.Minute), base.Add(40*time.Minute))
	seedRestriction(t, app, tenant, site, "198.51.100.77", "active", "", base.Add(6*time.Minute), app.Now().Add(20*time.Minute))
	seedRestriction(t, app, tenant, site, sharedClient, "expired", "", base.Add(-72*time.Hour), base.Add(-71*time.Hour))
	bySession := seedRestriction(t, app, tenant, site, "198.51.100.50", "expired", "", base.Add(2*time.Minute), base.Add(12*time.Minute))
	if got := owner.Do("POST", "/api/v1/orgs/"+tenant.OrgID+"/events/"+strconv.FormatInt(target.ID, 10)+"/dispute", map[string]any{"note": "legitimate search"}); got.Status != 201 {
		t.Fatalf("dispute: %d %s", got.Status, got.Body)
	}

	var view contextBody
	got := getJSON(t, owner, eventPath(tenant.OrgID, target.ID), 200, &view)
	if view.Event != target {
		t.Fatalf("event differs from the list row: %+v", view.Event)
	}
	if view.Dispute == nil || view.Dispute.Note != "legitimate search" || view.Dispute.By != tenant.UserID {
		t.Fatalf("dispute: %+v", view.Dispute)
	}
	if view.Site == nil || view.Site.ID != site.SiteID || view.Site.Hostname != site.Hostname || view.Site.Name != "shop" || view.Site.EnvironmentID != site.EnvironmentID ||
		view.Site.EnvironmentName != "test" || view.Site.EnvironmentKind != "test" || view.Site.ProjectID != site.ProjectID {
		t.Fatalf("site: %+v", view.Site)
	}
	if view.Agent == nil || view.Agent.ID != agent.AgentID || view.Agent.Version != "1.4.2" || view.Agent.Status != "active" || view.Agent.Health != "ok" ||
		view.Agent.PolicyVersion != "rev-2" || view.Agent.Name == "" || view.Agent.LastSeenAt == nil {
		t.Fatalf("agent: %+v", view.Agent)
	}
	policy := view.Policy
	if policy == nil || policy.VersionLabel != "rev-1" || policy.RouteID != sharedRoute || policy.RuleID != "query.q.max_length" || policy.ReasonCode != "QUERY_LENGTH" || policy.Field != "q" || !policy.RouteExists {
		t.Fatalf("policy: %+v", policy)
	}
	if policy.Decided == nil || *policy.Decided != (versionBody{ID: decided, Serial: 1, Label: "rev-1", State: "superseded", RoutePresent: true}) {
		t.Fatalf("decided version: %+v", policy.Decided)
	}
	if policy.Running == nil || *policy.Running != (versionBody{ID: running, Serial: 2, Label: "rev-2", State: "active", RoutePresent: true}) {
		t.Fatalf("running version: %+v", policy.Running)
	}
	if len(view.Restrictions) != 3 || view.Restrictions[0].ID != byAddress || view.Restrictions[1].ID != byEvent || view.Restrictions[2].ID != bySession {
		t.Fatalf("linked restrictions: %+v", view.Restrictions)
	}
	if third := view.Restrictions[2]; strings.Join(third.LinkedBy, ",") != "session" || third.Address != "198.51.100.50" || third.State != "expired" || third.RemainingSeconds != 0 {
		t.Fatalf("restriction linked through an address of the same alias: %+v", third)
	}
	first, second := view.Restrictions[0], view.Restrictions[1]
	if first.State != "revoked" || first.Address != sharedClient || first.RouteID != sharedRoute || strings.Join(first.LinkedBy, ",") != "address" || first.RemainingSeconds != 0 || first.SiteID != site.SiteID {
		t.Fatalf("restriction linked by address: %+v", first)
	}
	if second.State != "active" || second.Address != "198.51.100.9" || strings.Join(second.LinkedBy, ",") != "event" || second.RemainingSeconds != 1200 ||
		len(second.Tasks) != 1 || second.Tasks[0].Provider != "cloudflare" || second.Tasks[0].State != "confirmed" || second.Tasks[0].Mode != "enforce" || !second.CreatedAt.Equal(base.Add(5*time.Minute)) {
		t.Fatalf("restriction linked by event: %+v", second)
	}
	session := view.Session
	if session == nil || session.SessionRef != sharedSession || session.WindowSeconds != 1800 || session.MoreBefore || session.MoreAfter {
		t.Fatalf("session block: %+v", session)
	}
	if before, after := requests(session.Before), requests(session.After); strings.Join(before, ",") != requestID(3)+","+requestID(2) || strings.Join(after, ",") != requestID(5) {
		t.Fatalf("neighbours: before %v after %v", before, after)
	}
	if len(view.Withheld) != 0 {
		t.Fatalf("owner had sections withheld: %v", view.Withheld)
	}
	if bytes.Contains(got.Body, []byte(remoteSecret)) || bytes.Contains(got.Body, []byte("operator restriction for a test")) {
		t.Fatalf("context exposes restriction internals: %s", got.Body)
	}
	noContentKeys(t, "event context", got.Body)

	var raw map[string]json.RawMessage
	got.JSON(t, &raw)
	sameKeys(t, "context", got.Body, "event", "dispute", "site", "agent", "policy", "restrictions", "session", "withheld")
	sameKeys(t, "context event", raw["event"], eventKeys...)
	var nested struct {
		Session struct {
			Before []json.RawMessage `json:"before"`
		} `json:"session"`
		Restrictions []json.RawMessage `json:"restrictions"`
	}
	got.JSON(t, &nested)
	sameKeys(t, "neighbour event", nested.Session.Before[0], eventKeys...)
	sameKeys(t, "linked restriction", nested.Restrictions[1], "id", "site_id", "state", "address", "route_id", "linked_by", "created_at", "updated_at", "expires_at", "remaining_seconds", "tasks")
	listed := owner.Do("GET", "/api/v1/orgs/"+tenant.OrgID+"/events?limit=1", nil)
	var page struct {
		Items []json.RawMessage `json:"items"`
	}
	listed.JSON(t, &page)
	sameKeys(t, "list event", page.Items[0], eventKeys...)

	bare := eventByRequest(t, owner, tenant.OrgID, requestID(8))
	view = contextBody{}
	getJSON(t, owner, eventPath(tenant.OrgID, bare.ID), 200, &view)
	if view.Session != nil || len(view.Restrictions) != 0 || view.Restrictions == nil || view.Dispute != nil {
		t.Fatalf("event without alias or address: %+v", view)
	}
	if view.Policy == nil || view.Policy.Decided != nil || view.Policy.RouteExists || view.Policy.Running == nil || view.Policy.Running.RoutePresent || view.Policy.VersionLabel != "rev-9" {
		t.Fatalf("policy of an event on a removed route: %+v", view.Policy)
	}
	lone := eventByRequest(t, owner, tenant.OrgID, requestID(7))
	view = contextBody{}
	getJSON(t, owner, eventPath(tenant.OrgID, lone.ID), 200, &view)
	if view.Session != nil {
		t.Fatalf("event without a session alias received neighbours: %+v", view.Session)
	}
}

func TestEventContextNeighboursAreBounded(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("bounded")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	owner := coretest.Login(t, app, h, tenant.UserID)
	base := app.Now().Add(-time.Hour)
	batch := []map[string]any{}
	for i := 1; i <= 30; i++ {
		batch = append(batch, sample(requestID(100+i), base.Add(-time.Duration(i)*time.Second)), sample(requestID(200+i), base.Add(time.Duration(i)*time.Second)))
	}
	batch = append(batch, lengthRefusal(requestID(1), base), sample(requestID(2), base), sample(requestID(3), base))
	mustIngest(t, h, agent, batch...)
	target := eventByRequest(t, owner, tenant.OrgID, requestID(1))
	var view contextBody
	getJSON(t, owner, eventPath(tenant.OrgID, target.ID), 200, &view)
	if view.Session == nil || len(view.Session.Before)+len(view.Session.After) != 50 || len(view.Session.Before) != 25 || !view.Session.MoreBefore || !view.Session.MoreAfter {
		t.Fatalf("neighbour bound: %+v", view.Session)
	}
	if view.Session.Before[0].RequestID != requestID(101) || view.Session.After[0].RequestID != requestID(2) || view.Session.After[1].RequestID != requestID(3) || view.Session.After[2].RequestID != requestID(201) {
		t.Fatalf("neighbour order: before %v after %v", requests(view.Session.Before)[:3], requests(view.Session.After)[:3])
	}
	for _, item := range append(view.Session.Before, view.Session.After...) {
		if item.ID == target.ID || item.SessionRef != sharedSession {
			t.Fatalf("neighbour list holds a wrong row: %+v", item)
		}
	}
	if view.Policy == nil || view.Policy.Decided != nil || view.Policy.Running != nil || view.Policy.RouteExists {
		t.Fatalf("site without a published policy: %+v", view.Policy)
	}
}

func TestEventContextPermissionsAndScope(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	first := coretest.NewSite(t, app, tenant, coretest.Unique("first")+".example")
	second := coretest.NewSite(t, app, tenant, coretest.Unique("second")+".example")
	firstAgent, secondAgent := coretest.NewAgent(t, app, tenant, first), coretest.NewAgent(t, app, tenant, second)
	owner := coretest.Login(t, app, h, tenant.UserID)
	now := app.Now().Add(-time.Minute)
	mustIngest(t, h, firstAgent, lengthRefusal(requestID(1), now), sample(requestID(2), now.Add(time.Second)))
	mustIngest(t, h, secondAgent, sample(requestID(3), now.Add(2*time.Second)))
	seedVersion(t, app, tenant, first, 1, "active", true, "search")
	mine := eventByRequest(t, owner, tenant.OrgID, requestID(1))
	elsewhere := eventByRequest(t, owner, tenant.OrgID, requestID(3))
	seedRestriction(t, app, tenant, first, sharedClient, "active", "", app.Now(), app.Now().Add(10*time.Minute))
	path := eventPath(tenant.OrgID, mine.ID)

	if len(core.Roles) != 6 {
		t.Fatalf("role list changed, the matrix must be updated: %v", core.Roles)
	}
	for _, role := range core.Roles {
		member := coretest.NewMember(t, app, tenant, role)
		var view contextBody
		getJSON(t, coretest.Login(t, app, h, member.UserID), path, 200, &view)
		if view.Agent == nil || view.Policy == nil || view.Site == nil || len(view.Restrictions) != 1 || len(view.Withheld) != 0 {
			t.Fatalf("role %s: %+v", role, view)
		}
	}

	var narrow contextBody
	got := getJSON(t, apiKey(t, app, h, tenant, "", core.EventRead), path, 200, &narrow)
	if narrow.Agent != nil || narrow.Policy != nil || narrow.Site != nil || narrow.Restrictions == nil || len(narrow.Restrictions) != 0 || strings.Join(narrow.Withheld, ",") != "site,agent,policy,restrictions" {
		t.Fatalf("key with event.read only: %s", got.Body)
	}
	if narrow.Event != mine || narrow.Session == nil || len(narrow.Session.After) != 1 {
		t.Fatalf("key with event.read only lost event data: %s", got.Body)
	}
	var wide contextBody
	getJSON(t, apiKey(t, app, h, tenant, "", core.EventRead, core.AgentRead, core.PolicyRead, core.RestrictionRead, core.ProjectRead), path, 200, &wide)
	if wide.Agent == nil || wide.Policy == nil || wide.Site == nil || len(wide.Restrictions) != 1 || len(wide.Withheld) != 0 {
		t.Fatalf("key with every read permission: %+v", wide)
	}
	refused(t, apiKey(t, app, h, tenant, "", core.PolicyRead, core.AgentRead, core.RestrictionRead, core.AuditRead), path, "PERMISSION_DENIED")

	bound := apiKey(t, app, h, tenant, first.EnvironmentID, core.EventRead, core.AgentRead)
	var scoped contextBody
	getJSON(t, bound, path, 200, &scoped)
	if scoped.Event.EnvironmentID != first.EnvironmentID || scoped.Session == nil || len(scoped.Session.After) != 1 || scoped.Session.After[0].EnvironmentID != first.EnvironmentID {
		t.Fatalf("environment-bound key: %+v", scoped)
	}
	refused(t, bound, eventPath(tenant.OrgID, elsewhere.ID), "EVENT_UNKNOWN")
	var whole contextBody
	getJSON(t, owner, path, 200, &whole)
	if len(whole.Session.After) != 1 {
		t.Fatalf("neighbours crossed into another site: %v", requests(whole.Session.After))
	}

	outsider := coretest.Login(t, app, h, coretest.NewTenant(t, app).UserID)
	refused(t, outsider, path, "ORGANIZATION_UNKNOWN")
	refused(t, &coretest.Client{T: t, Handler: h}, path, "SESSION_REQUIRED")
	for _, id := range []string{"0", "-4", "abc", "999999999999", "1e3"} {
		refused(t, owner, "/api/v1/orgs/"+tenant.OrgID+"/events/"+id+"/context", "EVENT_UNKNOWN")
	}
}

func TestEventContextStaysInsideTheOrganisation(t *testing.T) {
	app, _, h := setup(t, 0)
	hostname := coretest.Unique("shared") + ".example"
	a := newSide(t, app, h, hostname, "block", 3)
	b := newSide(t, app, h, hostname, "block", 4)
	empty := coretest.NewTenant(t, app)
	for _, side := range []*side{a, b} {
		seedVersion(t, app, side.tenant, side.site, 1, "active", true, sharedRoute)
		seedRestriction(t, app, side.tenant, side.site, sharedClient, "active", "", app.Now(), app.Now().Add(10*time.Minute))
	}
	for _, pair := range [][2]*side{{a, b}, {b, a}} {
		own, other := pair[0], pair[1]
		mine := list(t, own.client, own.tenant.OrgID, "limit=1").Items[0]
		theirs := list(t, other.client, other.tenant.OrgID, "limit=1").Items[0]
		var view contextBody
		got := getJSON(t, own.client, eventPath(own.tenant.OrgID, mine.ID), 200, &view)
		if view.Session == nil || len(view.Session.Before)+len(view.Session.After) != own.count-1 || len(view.Restrictions) != 1 || view.Agent.ID != own.agent.AgentID || view.Site.ID != own.site.SiteID {
			t.Fatalf("own context: %s", got.Body)
		}
		for _, item := range append(view.Session.Before, view.Session.After...) {
			if item.AgentID != own.agent.AgentID || item.SiteID != own.site.SiteID {
				t.Fatalf("neighbour from another organisation: %+v", item)
			}
		}
		for _, foreign := range []string{other.tenant.OrgID, other.agent.AgentID, other.site.SiteID} {
			if bytes.Contains(got.Body, []byte(foreign)) {
				t.Fatalf("context carries an identifier of another organisation: %s", got.Body)
			}
		}
		refused(t, own.client, eventPath(own.tenant.OrgID, theirs.ID), "EVENT_UNKNOWN")
		refused(t, own.client, eventPath(other.tenant.OrgID, theirs.ID), "ORGANIZATION_UNKNOWN")
		refused(t, own.client, eventPath(other.tenant.OrgID, mine.ID), "ORGANIZATION_UNKNOWN")
	}
	nobody := coretest.Login(t, app, h, empty.UserID)
	refused(t, nobody, eventPath(empty.OrgID, list(t, a.client, a.tenant.OrgID, "limit=1").Items[0].ID), "EVENT_UNKNOWN")
	refused(t, nobody, eventPath(empty.OrgID, 1), "EVENT_UNKNOWN")
}
