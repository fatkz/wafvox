package events

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func sessionPath(org, ref, query string) string {
	path := "/api/v1/orgs/" + org + "/sessions/" + ref
	if query != "" {
		path += "?" + query
	}
	return path
}

type sessionWorld struct {
	tenant        coretest.Tenant
	first, second coretest.Site
	owner         *coretest.Client
	base          time.Time
}

func newSessionWorld(t *testing.T, app *core.App, h http.Handler) sessionWorld {
	t.Helper()
	w := sessionWorld{tenant: coretest.NewTenant(t, app), base: app.Now().Add(-10 * time.Minute)}
	w.first = coretest.NewSite(t, app, w.tenant, coretest.Unique("one")+".example")
	w.second = coretest.NewSite(t, app, w.tenant, coretest.Unique("two")+".example")
	firstAgent, secondAgent := coretest.NewAgent(t, app, w.tenant, w.first), coretest.NewAgent(t, app, w.tenant, w.second)
	w.owner = coretest.Login(t, app, h, w.tenant.UserID)
	mustIngest(t, h, firstAgent,
		sample(requestID(1), w.base),
		sample(requestID(2), w.base.Add(time.Minute)),
		sample(requestID(3), w.base.Add(2*time.Minute)),
		lengthRefusal(requestID(4), w.base.Add(3*time.Minute)),
		lengthRefusal(requestID(5), w.base.Add(4*time.Minute)),
		restricted(requestID(6), w.base.Add(5*time.Minute)),
		with(sample(requestID(7), w.base.Add(6*time.Minute)), "session_ref", otherSession),
		with(sample(requestID(8), w.base.Add(7*time.Minute)), "session_ref", ""),
	)
	mustIngest(t, h, secondAgent, sample(requestID(9), w.base.Add(8*time.Minute)))
	return w
}

func TestSessionHistorySummarisesOneAlias(t *testing.T) {
	app, _, h := setup(t, 0)
	w := newSessionWorld(t, app, h)
	org := w.tenant.OrgID
	var view sessionBody
	got := getJSON(t, w.owner, sessionPath(org, sharedSession, ""), 200, &view)
	if view.SessionRef != sharedSession || view.Events != 7 || view.Truncated || !view.FirstSeenAt.Equal(w.base) || !view.LastSeenAt.Equal(w.base.Add(8*time.Minute)) {
		t.Fatalf("session header: %s", got.Body)
	}
	if view.To.Sub(view.From) != 7*24*time.Hour+5*time.Minute || !view.To.Equal(app.Now().Add(5*time.Minute)) {
		t.Fatalf("default range: %s to %s", view.From, view.To)
	}
	if len(view.ByAction) != 3 || view.ByAction["allow"] != 4 || view.ByAction["block"] != 3 || view.ByAction["rate_limit"] != 0 {
		t.Fatalf("actions: %v", view.ByAction)
	}
	reasons, _ := json.Marshal(view.ByReason)
	if string(reasons) != `[{"reason_code":"POLICY_OK","events":4},{"reason_code":"QUERY_LENGTH","events":2},{"reason_code":"ACTIVE_RESTRICTION","events":1}]` {
		t.Fatalf("reasons: %s", reasons)
	}
	routes, _ := json.Marshal(view.Routes)
	if string(routes) != `[{"route_id":"checkout","events":5,"blocked":1},{"route_id":"search","events":2,"blocked":2}]` {
		t.Fatalf("routes: %s", routes)
	}
	if len(view.Sites) != 2 || view.Sites[0].SiteID != w.first.SiteID || view.Sites[0].Events != 6 || view.Sites[1].SiteID != w.second.SiteID || view.Sites[1].Events != 1 {
		t.Fatalf("sites: %+v", view.Sites)
	}
	if view.Restricted || view.Restriction.State != "none" || view.Restriction.RefusedEvents != 1 || view.Restriction.LastRefusedAt == nil || !view.Restriction.LastRefusedAt.Equal(w.base.Add(5*time.Minute)) ||
		view.Restriction.OperatorRestrictions == nil || len(view.Restriction.OperatorRestrictions) != 0 {
		t.Fatalf("restriction state: %+v", view.Restriction)
	}
	if len(view.Items) != 7 || view.NextBefore != nil || view.Items[0].RequestID != requestID(9) || view.Items[6].RequestID != requestID(1) {
		t.Fatalf("event page: %v", requests(view.Items))
	}
	listed := list(t, w.owner, org, "session_ref="+sharedSession)
	for i, item := range view.Items {
		if item != listed.Items[i] {
			t.Fatalf("session row %d differs from the event list: %+v", i, item)
		}
	}
	sameKeys(t, "session", got.Body, "session_ref", "from", "to", "first_seen_at", "last_seen_at", "events", "truncated", "by_action", "by_reason", "routes", "sites", "restricted", "restriction", "items", "next_before")
	var raw struct {
		Items []json.RawMessage `json:"items"`
	}
	got.JSON(t, &raw)
	sameKeys(t, "session event", raw.Items[0], eventKeys...)
	noContentKeys(t, "session history", got.Body)

	seen := []string{}
	cursor := ""
	for page := range 4 {
		var part sessionBody
		getJSON(t, w.owner, sessionPath(org, sharedSession, "limit=3"+cursor), 200, &part)
		if part.Events != 7 || len(part.ByReason) != 3 {
			t.Fatalf("page %d changed the summary: %+v", page, part)
		}
		seen = append(seen, requests(part.Items)...)
		if part.NextBefore == nil {
			break
		}
		if len(part.Items) != 3 || *part.NextBefore != part.Items[2].ID {
			t.Fatalf("page %d cursor: %+v", page, part.NextBefore)
		}
		cursor = "&before=" + strconv.FormatInt(*part.NextBefore, 10)
	}
	if strings.Join(seen, ",") != strings.Join(requests(view.Items), ",") {
		t.Fatalf("paged rows: %v", seen)
	}

	var bySite sessionBody
	getJSON(t, w.owner, sessionPath(org, sharedSession, "site="+w.second.SiteID), 200, &bySite)
	if bySite.Events != 1 || len(bySite.Items) != 1 || bySite.Items[0].SiteID != w.second.SiteID || len(bySite.Routes) != 1 || bySite.Restriction.RefusedEvents != 0 {
		t.Fatalf("site filter: %+v", bySite)
	}
	var byEnvironment sessionBody
	getJSON(t, w.owner, sessionPath(org, sharedSession, "environment="+w.first.EnvironmentID), 200, &byEnvironment)
	if byEnvironment.Events != 6 || len(byEnvironment.Sites) != 1 {
		t.Fatalf("environment filter: %+v", byEnvironment)
	}
	values := url.Values{"from": {w.base.Add(3 * time.Minute).Format(time.RFC3339)}, "to": {w.base.Add(5 * time.Minute).Format(time.RFC3339)}}
	var ranged sessionBody
	getJSON(t, w.owner, sessionPath(org, sharedSession, values.Encode()), 200, &ranged)
	if ranged.Events != 2 || ranged.ByAction["block"] != 2 || !ranged.FirstSeenAt.Equal(w.base.Add(3*time.Minute)) || !ranged.LastSeenAt.Equal(w.base.Add(4*time.Minute)) || ranged.Restriction.RefusedEvents != 0 {
		t.Fatalf("range filter: %+v", ranged)
	}

	active := seedRestriction(t, app, w.tenant, w.first, sharedClient, "active", "", app.Now().Add(-time.Minute), app.Now().Add(9*time.Minute))
	seedRestriction(t, app, w.tenant, w.first, sharedClient, "revoked", "", app.Now().Add(-2*time.Minute), app.Now().Add(9*time.Minute))
	seedRestriction(t, app, w.tenant, w.first, sharedClient, "active", "", app.Now().Add(-90*time.Minute), app.Now().Add(-30*time.Minute))
	seedRestriction(t, app, w.tenant, w.first, "198.51.100.200", "active", "", app.Now().Add(-time.Minute), app.Now().Add(9*time.Minute))
	var held sessionBody
	got = getJSON(t, w.owner, sessionPath(org, sharedSession, ""), 200, &held)
	if !held.Restricted || held.Restriction.State != "active" || len(held.Restriction.OperatorRestrictions) != 1 {
		t.Fatalf("operator restriction on the session address: %s", got.Body)
	}
	item := held.Restriction.OperatorRestrictions[0]
	if item.ID != active || item.State != "active" || item.Address != sharedClient || item.RemainingSeconds != 540 || strings.Join(item.LinkedBy, ",") != "address" || len(item.Tasks) != 1 {
		t.Fatalf("operator restriction row: %+v", item)
	}
	if bytes.Contains(got.Body, []byte(remoteSecret)) {
		t.Fatalf("session history exposes a provider reference: %s", got.Body)
	}
	noContentKeys(t, "session history with a restriction", got.Body)
}

func TestSessionHistoryBounds(t *testing.T) {
	app, _, h := setup(t, 0)
	w := newSessionWorld(t, app, h)
	org := w.tenant.OrgID
	now := app.Now()
	stamp := func(at time.Time) string { return url.QueryEscape(at.Format(time.RFC3339)) }
	refused(t, w.owner, sessionPath(org, strings.Repeat("d", 64), ""), "SESSION_UNKNOWN")
	refused(t, w.owner, sessionPath(org, otherSession, "site="+w.second.SiteID), "SESSION_UNKNOWN")
	refused(t, w.owner, sessionPath(org, sharedSession, "from="+stamp(now.Add(-72*time.Hour))+"&to="+stamp(now.Add(-48*time.Hour))), "SESSION_UNKNOWN")
	for _, raw := range []string{"abc", strings.Repeat("B", 64), strings.Repeat("b", 63), strings.Repeat("b", 65), "sid%3Ds3cr3t-cookie-value", strings.Repeat("g", 64)} {
		got := w.owner.Do("GET", sessionPath(org, raw, ""), nil)
		if got.Status != 404 || got.Code() != "SESSION_UNKNOWN" || bytes.Contains(got.Body, []byte("s3cr3t")) {
			t.Fatalf("malformed alias %q: %d %s", raw, got.Status, got.Body)
		}
	}
	for query, code := range map[string]string{
		"limit=0":        "LIMIT_INVALID",
		"limit=-1":       "LIMIT_INVALID",
		"limit=two":      "LIMIT_INVALID",
		"before=0":       "CURSOR_INVALID",
		"before=x":       "CURSOR_INVALID",
		"from=yesterday": "FILTER_INVALID",
		"to=2026-13-01":  "FILTER_INVALID",
		"site=shop":      "FILTER_INVALID",
		"environment=1":  "FILTER_INVALID",
		"from=" + stamp(now) + "&to=" + stamp(now.Add(-time.Hour)):       "FILTER_INVALID",
		"from=" + stamp(now) + "&to=" + stamp(now):                       "FILTER_INVALID",
		"from=" + stamp(now.Add(-32*24*time.Hour)) + "&to=" + stamp(now): "RANGE_TOO_LARGE",
		"from=" + stamp(now.Add(-32*24*time.Hour)):                       "RANGE_TOO_LARGE",
	} {
		refused(t, w.owner, sessionPath(org, sharedSession, query), code)
	}
	var wide sessionBody
	getJSON(t, w.owner, sessionPath(org, sharedSession, "limit=100000"), 200, &wide)
	if len(wide.Items) != 7 || wide.NextBefore != nil {
		t.Fatalf("oversized limit: %d rows", len(wide.Items))
	}
	var month sessionBody
	getJSON(t, w.owner, sessionPath(org, sharedSession, "from="+stamp(now.Add(-31*24*time.Hour))+"&to="+stamp(now)), 200, &month)
	if month.Events != 7 {
		t.Fatalf("largest allowed range: %+v", month)
	}
	var early sessionBody
	getJSON(t, w.owner, sessionPath(org, sharedSession, "to="+stamp(w.base.Add(time.Minute))), 200, &early)
	if early.Events != 1 || early.To.Sub(early.From) != 7*24*time.Hour {
		t.Fatalf("range with only an end: %+v", early)
	}
	foreign := list(t, w.owner, org, "session_ref="+otherSession).Items[0].ID
	var crossed sessionBody
	getJSON(t, w.owner, sessionPath(org, sharedSession, "before="+strconv.FormatInt(foreign, 10)), 200, &crossed)
	for _, item := range crossed.Items {
		if item.SessionRef != sharedSession {
			t.Fatalf("cursor of another alias returned its rows: %+v", item)
		}
	}
	var missing sessionBody
	getJSON(t, w.owner, sessionPath(org, sharedSession, "before=999999999999"), 200, &missing)
	if len(missing.Items) != 0 || missing.Events != 7 {
		t.Fatalf("unknown cursor: %+v", missing)
	}
}

func TestSessionHistoryPermissionsAndScope(t *testing.T) {
	app, _, h := setup(t, 0)
	w := newSessionWorld(t, app, h)
	org := w.tenant.OrgID
	path := sessionPath(org, sharedSession, "")
	seedRestriction(t, app, w.tenant, w.first, sharedClient, "active", "", app.Now().Add(-time.Minute), app.Now().Add(9*time.Minute))
	if len(core.Roles) != 6 {
		t.Fatalf("role list changed, the matrix must be updated: %v", core.Roles)
	}
	for _, role := range core.Roles {
		member := coretest.NewMember(t, app, w.tenant, role)
		var view sessionBody
		getJSON(t, coretest.Login(t, app, h, member.UserID), path, 200, &view)
		if view.Events != 7 || !view.Restricted || len(view.Restriction.OperatorRestrictions) != 1 {
			t.Fatalf("role %s: %+v", role, view)
		}
	}
	var narrow sessionBody
	got := getJSON(t, apiKey(t, app, h, w.tenant, "", core.EventRead), path, 200, &narrow)
	if narrow.Events != 7 || narrow.Restricted || narrow.Restriction.State != "unknown" || narrow.Restriction.OperatorRestrictions != nil || narrow.Restriction.RefusedEvents != 1 {
		t.Fatalf("key with event.read only: %s", got.Body)
	}
	if bytes.Contains(got.Body, []byte(`"operator_restrictions":[`)) {
		t.Fatalf("key without restriction.read received restrictions: %s", got.Body)
	}
	var wide sessionBody
	getJSON(t, apiKey(t, app, h, w.tenant, "", core.EventRead, core.RestrictionRead), path, 200, &wide)
	if !wide.Restricted || len(wide.Restriction.OperatorRestrictions) != 1 {
		t.Fatalf("key with restriction.read: %+v", wide.Restriction)
	}
	refused(t, apiKey(t, app, h, w.tenant, "", core.RestrictionRead, core.AuditRead, core.PolicyRead), path, "PERMISSION_DENIED")

	bound := apiKey(t, app, h, w.tenant, w.second.EnvironmentID, core.EventRead, core.RestrictionRead)
	var scoped sessionBody
	getJSON(t, bound, path, 200, &scoped)
	if scoped.Events != 1 || len(scoped.Items) != 1 || scoped.Items[0].EnvironmentID != w.second.EnvironmentID || len(scoped.Sites) != 1 || scoped.Restricted || len(scoped.Restriction.OperatorRestrictions) != 0 {
		t.Fatalf("environment-bound key: %+v", scoped)
	}
	getJSON(t, bound, sessionPath(org, sharedSession, "environment="+w.first.EnvironmentID), 200, &scoped)
	if scoped.Events != 1 || scoped.Items[0].EnvironmentID != w.second.EnvironmentID {
		t.Fatalf("environment-bound key widened its scope: %+v", scoped)
	}
	refused(t, bound, sessionPath(org, sharedSession, "site="+w.first.SiteID), "SESSION_UNKNOWN")
	refused(t, bound, sessionPath(org, otherSession, ""), "SESSION_UNKNOWN")
	inFirst := list(t, w.owner, org, "environment="+w.first.EnvironmentID+"&limit=1").Items[0].ID
	getJSON(t, bound, sessionPath(org, sharedSession, "before="+strconv.FormatInt(inFirst+1000, 10)), 200, &scoped)
	for _, item := range scoped.Items {
		if item.EnvironmentID != w.second.EnvironmentID {
			t.Fatalf("cursor left the environment: %+v", item)
		}
	}

	outsider := coretest.Login(t, app, h, coretest.NewTenant(t, app).UserID)
	refused(t, outsider, path, "ORGANIZATION_UNKNOWN")
	refused(t, &coretest.Client{T: t, Handler: h}, path, "SESSION_REQUIRED")
}

func TestSessionHistoryStaysInsideTheOrganisation(t *testing.T) {
	app, _, h := setup(t, 0)
	hostname := coretest.Unique("shared") + ".example"
	a := newSide(t, app, h, hostname, "allow", 5)
	b := newSide(t, app, h, hostname, "block", 2)
	seedRestriction(t, app, b.tenant, b.site, sharedClient, "active", "", app.Now().Add(-time.Minute), app.Now().Add(9*time.Minute))
	for _, pair := range [][2]*side{{a, b}, {b, a}} {
		own, other := pair[0], pair[1]
		var view sessionBody
		got := getJSON(t, own.client, sessionPath(own.tenant.OrgID, sharedSession, ""), 200, &view)
		if view.Events != int64(own.count) || view.ByAction[own.action] != int64(own.count) || view.ByAction[other.action] != 0 || len(view.Items) != own.count || len(view.Sites) != 1 || view.Sites[0].SiteID != own.site.SiteID {
			t.Fatalf("own session history: %s", got.Body)
		}
		if view.Restricted != (own == b) {
			t.Fatalf("restriction of another organisation changed the state: %+v", view.Restriction)
		}
		for _, foreign := range []string{other.tenant.OrgID, other.agent.AgentID, other.site.SiteID} {
			if bytes.Contains(got.Body, []byte(foreign)) {
				t.Fatalf("session history carries an identifier of another organisation: %s", got.Body)
			}
		}
		theirs := list(t, other.client, other.tenant.OrgID, "limit=1").Items[0].ID
		var crossed sessionBody
		getJSON(t, own.client, sessionPath(own.tenant.OrgID, sharedSession, "before="+strconv.FormatInt(theirs, 10)), 200, &crossed)
		if len(crossed.Items) != 0 || crossed.NextBefore != nil {
			t.Fatalf("cursor of another organisation returned rows: %+v", crossed.Items)
		}
		refused(t, own.client, sessionPath(other.tenant.OrgID, sharedSession, ""), "ORGANIZATION_UNKNOWN")
		refused(t, own.client, sessionPath(own.tenant.OrgID, sharedSession, "site="+other.site.SiteID), "SESSION_UNKNOWN")
		refused(t, own.client, sessionPath(own.tenant.OrgID, sharedSession, "environment="+other.site.EnvironmentID), "SESSION_UNKNOWN")
	}
	empty := coretest.NewTenant(t, app)
	refused(t, coretest.Login(t, app, h, empty.UserID), sessionPath(empty.OrgID, sharedSession, ""), "SESSION_UNKNOWN")
}

func refusedPath(org, query string) string {
	path := "/api/v1/orgs/" + org + "/traffic/restrictions"
	if query != "" {
		path += "?" + query
	}
	return path
}

func TestRefusedSessionCount(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	first := coretest.NewSite(t, app, tenant, coretest.Unique("one")+".example")
	second := coretest.NewSite(t, app, tenant, coretest.Unique("two")+".example")
	firstAgent, secondAgent := coretest.NewAgent(t, app, tenant, first), coretest.NewAgent(t, app, tenant, second)
	owner := coretest.Login(t, app, h, tenant.UserID)
	org := tenant.OrgID
	now := app.Now()

	var none refusedBody
	got := getJSON(t, owner, refusedPath(org, ""), 200, &none)
	if none.Window != "15m" || none.Source != "events" || none.RefusedSessions != 0 || none.RefusedClients != 0 || none.Refusals != 0 || none.LastRefusedAt != nil || none.Truncated ||
		none.Operator == nil || none.Operator.Active != 0 || none.Operator.Source != "managed_restrictions" || !none.To.Equal(now) || none.To.Sub(none.From) != 15*time.Minute {
		t.Fatalf("organisation without traffic: %s", got.Body)
	}
	sameKeys(t, "refused sessions", got.Body, "window", "from", "to", "source", "refused_sessions", "refused_addresses", "refusals", "last_refused_at", "truncated", "operator_restrictions")

	mustIngest(t, h, firstAgent,
		restricted(requestID(1), now.Add(-time.Minute)),
		restricted(requestID(2), now.Add(-2*time.Minute)),
		with(restricted(requestID(3), now.Add(-3*time.Minute)), "session_ref", otherSession, "client_address", "198.51.100.4"),
		with(restricted(requestID(4), now.Add(-4*time.Minute)), "session_ref", "", "client_address", "198.51.100.5"),
		with(restricted(requestID(5), now.Add(-30*time.Minute)), "session_ref", strings.Repeat("e", 64)),
		lengthRefusal(requestID(6), now.Add(-time.Minute)),
		sample(requestID(7), now.Add(-time.Minute)),
	)
	mustIngest(t, h, secondAgent, with(restricted(requestID(8), now.Add(-6*time.Minute)), "session_ref", strings.Repeat("f", 64), "client_address", "198.51.100.6"))
	seedRestriction(t, app, tenant, first, sharedClient, "active", "", now.Add(-time.Minute), now.Add(9*time.Minute))
	seedRestriction(t, app, tenant, first, "198.51.100.4", "partial", "", now.Add(-time.Minute), now.Add(9*time.Minute))
	seedRestriction(t, app, tenant, second, "198.51.100.6", "active", "", now.Add(-time.Minute), now.Add(9*time.Minute))
	seedRestriction(t, app, tenant, first, "198.51.100.7", "revoked", "", now.Add(-time.Minute), now.Add(9*time.Minute))
	seedRestriction(t, app, tenant, first, "198.51.100.8", "active", "", now.Add(-50*time.Minute), now.Add(-10*time.Minute))

	check := func(client *coretest.Client, query string, sessions, addresses, refusals, operator int64) refusedBody {
		t.Helper()
		var view refusedBody
		got := getJSON(t, client, refusedPath(org, query), 200, &view)
		active := int64(-1)
		if view.Operator != nil {
			active = view.Operator.Active
		}
		if view.RefusedSessions != sessions || view.RefusedClients != addresses || view.Refusals != refusals || active != operator {
			t.Fatalf("%q: %s", query, got.Body)
		}
		noContentKeys(t, "refused sessions", got.Body)
		return view
	}
	view := check(owner, "", 3, 4, 5, 3)
	if view.LastRefusedAt == nil || !view.LastRefusedAt.Equal(now.Add(-time.Minute)) {
		t.Fatalf("last refusal: %+v", view.LastRefusedAt)
	}
	check(owner, "window=1h", 4, 4, 6, 3)
	check(owner, "window=5m", 2, 3, 4, 3)
	check(owner, "site="+first.SiteID, 2, 3, 4, 2)
	check(owner, "environment="+second.EnvironmentID, 1, 1, 1, 1)
	for query, code := range map[string]string{"window=2h": "WINDOW_INVALID", "window=900": "WINDOW_INVALID", "site=shop": "FILTER_INVALID", "environment=x": "FILTER_INVALID"} {
		refused(t, owner, refusedPath(org, query), code)
	}

	for _, role := range core.Roles {
		member := coretest.NewMember(t, app, tenant, role)
		check(coretest.Login(t, app, h, member.UserID), "", 3, 4, 5, 3)
	}
	check(apiKey(t, app, h, tenant, "", core.EventRead), "", 3, 4, 5, -1)
	check(apiKey(t, app, h, tenant, "", core.EventRead, core.RestrictionRead), "", 3, 4, 5, 3)
	refused(t, apiKey(t, app, h, tenant, "", core.RestrictionRead, core.PolicyRead), refusedPath(org, ""), "PERMISSION_DENIED")
	bound := apiKey(t, app, h, tenant, second.EnvironmentID, core.EventRead, core.RestrictionRead)
	check(bound, "", 1, 1, 1, 1)
	check(bound, "environment="+first.EnvironmentID, 1, 1, 1, 1)
	check(bound, "site="+first.SiteID, 0, 0, 0, 0)

	other := coretest.NewTenant(t, app)
	outsider := coretest.Login(t, app, h, other.UserID)
	refused(t, outsider, refusedPath(org, ""), "ORGANIZATION_UNKNOWN")
	var foreign refusedBody
	getJSON(t, outsider, refusedPath(other.OrgID, "window=1h"), 200, &foreign)
	if foreign.RefusedSessions != 0 || foreign.Refusals != 0 || foreign.Operator.Active != 0 {
		t.Fatalf("another organisation sees refusals: %+v", foreign)
	}
	getJSON(t, outsider, refusedPath(other.OrgID, "site="+first.SiteID), 200, &foreign)
	if foreign.RefusedSessions != 0 || foreign.Refusals != 0 || foreign.Operator.Active != 0 {
		t.Fatalf("another organisation reached a site by its identifier: %+v", foreign)
	}
	refused(t, &coretest.Client{T: t, Handler: h}, refusedPath(org, ""), "SESSION_REQUIRED")
}
