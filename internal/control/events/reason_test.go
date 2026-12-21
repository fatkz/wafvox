package events

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestEventListFiltersByReasonCode(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	first := coretest.NewSite(t, app, tenant, coretest.Unique("reason")+".example")
	second := coretest.NewSite(t, app, tenant, coretest.Unique("reason")+".example")
	firstAgent, secondAgent := coretest.NewAgent(t, app, tenant, first), coretest.NewAgent(t, app, tenant, second)
	owner := coretest.Login(t, app, h, tenant.UserID)
	now := app.Now()
	mustIngest(t, h, firstAgent,
		sample(requestID(1), now.Add(-6*time.Minute)),
		lengthRefusal(requestID(2), now.Add(-5*time.Minute)),
		lengthRefusal(requestID(3), now.Add(-4*time.Minute)),
		with(lengthRefusal(requestID(4), now.Add(-3*time.Minute)), "reason_code", "QUERY_LENGTH_2"),
		with(lengthRefusal(requestID(5), now.Add(-2*time.Minute)), "reason_code", "QUERY", "action", "rate_limit"),
		restricted(requestID(6), now.Add(-time.Minute)),
	)
	mustIngest(t, h, secondAgent, lengthRefusal(requestID(7), now))
	org := tenant.OrgID
	cases := map[string][]string{
		"reason=QUERY_LENGTH":                                     {requestID(7), requestID(3), requestID(2)},
		"reason=QUERY_LENGTH_2":                                   {requestID(4)},
		"reason=QUERY":                                            {requestID(5)},
		"reason=POLICY_OK":                                        {requestID(1)},
		"reason=ACTIVE_RESTRICTION&action=block":                  {requestID(6)},
		"reason=QUERY_LENGTH&action=allow":                        {},
		"reason=NEVER_SEEN":                                       {},
		"reason=QUERY_LENGTH&site=" + first.SiteID:                {requestID(3), requestID(2)},
		"reason=QUERY_LENGTH&route_id=search&limit=2":             {requestID(7), requestID(3)},
		"reason=QUERY_LENGTH&environment=" + second.EnvironmentID: {requestID(7)},
		"reason=QUERY_LENGTH&from=" + now.Add(-270*time.Second).UTC().Format("2006-01-02T15:04:05Z"): {requestID(7), requestID(3)},
	}
	for query, want := range cases {
		page := list(t, owner, org, query)
		if got := requests(page.Items); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%q: got %v, expected %v", query, got, want)
		}
		for _, item := range page.Items {
			if code := strings.SplitN(strings.TrimPrefix(query, "reason="), "&", 2)[0]; item.ReasonCode != code {
				t.Fatalf("%q returned reason %s", query, item.ReasonCode)
			}
		}
	}
	head := list(t, owner, org, "reason=QUERY_LENGTH&limit=2")
	if len(head.Items) != 2 || head.NextBefore == nil {
		t.Fatalf("first page: %+v", head)
	}
	tail := list(t, owner, org, "reason=QUERY_LENGTH&limit=2&before="+strconv.FormatInt(*head.NextBefore, 10))
	if got := requests(tail.Items); strings.Join(got, ",") != requestID(2) || tail.NextBefore != nil {
		t.Fatalf("second page keeps the filter: %v", got)
	}
	for _, raw := range []string{"query_length", "Query_Length", "QUERY%20LENGTH", "QUERY-LENGTH", "1QUERY", "_QUERY", "QUERY%27%20OR%201%3D1", "%00", strings.Repeat("A", 65), "QUERY_LENGTH%0A"} {
		got := owner.Do("GET", "/api/v1/orgs/"+org+"/events?reason="+raw, nil)
		if got.Status != 400 || got.Code() != "FILTER_INVALID" {
			t.Fatalf("reason %q: %d %s", raw, got.Status, got.Body)
		}
	}
	if longest := list(t, owner, org, "reason="+strings.Repeat("A", 64)); len(longest.Items) != 0 {
		t.Fatalf("longest valid code: %+v", longest.Items)
	}
	if all := list(t, owner, org, "reason="); len(all.Items) != 7 {
		t.Fatalf("an empty value is no filter: %d rows", len(all.Items))
	}

	bound := apiKey(t, app, h, tenant, second.EnvironmentID, core.EventRead)
	for _, query := range []string{"reason=QUERY_LENGTH", "reason=QUERY_LENGTH&environment=" + first.EnvironmentID} {
		if got := requests(list(t, bound, org, query).Items); strings.Join(got, ",") != requestID(7) {
			t.Fatalf("environment-bound key with %q: %v", query, got)
		}
	}
	if got := list(t, bound, org, "reason=QUERY_LENGTH_2").Items; len(got) != 0 {
		t.Fatalf("environment-bound key saw another environment: %+v", got)
	}
	denied := apiKey(t, app, h, tenant, "", core.PolicyRead).Do("GET", "/api/v1/orgs/"+org+"/events?reason=QUERY_LENGTH", nil)
	if denied.Status != 403 || denied.Code() != "PERMISSION_DENIED" {
		t.Fatalf("key without event.read: %d %s", denied.Status, denied.Body)
	}
}

func TestReasonFilterStaysInsideTheOrganisation(t *testing.T) {
	app, _, h := setup(t, 0)
	hostname := coretest.Unique("shared") + ".example"
	a := newSide(t, app, h, hostname, "block", 3)
	b := newSide(t, app, h, hostname, "block", 5)
	empty := coretest.NewTenant(t, app)
	for _, pair := range [][2]*side{{a, b}, {b, a}} {
		own, other := pair[0], pair[1]
		page := list(t, own.client, own.tenant.OrgID, "reason=POLICY_OK")
		if len(page.Items) != own.count {
			t.Fatalf("own rows with the shared reason: %d, expected %d", len(page.Items), own.count)
		}
		for _, item := range page.Items {
			if item.AgentID != own.agent.AgentID || item.SiteID != own.site.SiteID {
				t.Fatalf("reason filter returned a row of another organisation: %+v", item)
			}
		}
		for _, extra := range []string{"&site=" + other.site.SiteID, "&environment=" + other.site.EnvironmentID} {
			if got := list(t, own.client, own.tenant.OrgID, "reason=POLICY_OK"+extra); len(got.Items) != 0 {
				t.Fatalf("reason filter with %q reached another organisation: %d rows", extra, len(got.Items))
			}
		}
		foreign := list(t, other.client, other.tenant.OrgID, "limit=1").Items[0].ID
		if got := list(t, own.client, own.tenant.OrgID, "reason=POLICY_OK&before="+strconv.FormatInt(foreign, 10)); len(got.Items) != 0 {
			t.Fatalf("cursor of another organisation returned rows: %d", len(got.Items))
		}
		if got := own.client.Do("GET", "/api/v1/orgs/"+other.tenant.OrgID+"/events?reason=POLICY_OK", nil); got.Status != 404 || got.Code() != "ORGANIZATION_UNKNOWN" {
			t.Fatalf("list of another organisation: %d %s", got.Status, got.Body)
		}
	}
	if got := list(t, coretest.Login(t, app, h, empty.UserID), empty.OrgID, "reason=POLICY_OK"); len(got.Items) != 0 || got.NextBefore != nil {
		t.Fatalf("organisation without events: %+v", got)
	}
}
