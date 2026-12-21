package events

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestSupportAccessRequiresStaffMFAAndGrant(t *testing.T) {
	app, clock, h := setup(t, 0)
	customer := coretest.NewTenant(t, app)
	hostname := coretest.Unique("customer") + ".example"
	site := coretest.NewSite(t, app, customer, hostname)
	agent := coretest.NewAgent(t, app, customer, site)
	bystander := coretest.NewTenant(t, app)
	bystanderSite := coretest.NewSite(t, app, bystander, coretest.Unique("bystander")+".example")
	bystanderAgent := coretest.NewAgent(t, app, bystander, bystanderSite)
	now := app.Now()
	mustIngest(t, h, agent, sample(requestID(1), now), with(sample(requestID(2), now.Add(-time.Minute)), "client_address", "2001:db8:1:2:3:4:5:6"), with(sample(requestID(3), now.Add(-2*time.Minute)), "client_address", ""))
	mustIngest(t, h, bystanderAgent, with(sample(requestID(1), now), "route_id", "bystander-route"))
	staff := newStaff(t, app)
	owner := coretest.Login(t, app, h, customer.UserID)
	organizations := "/api/v1/platform/organizations"
	events := organizations + "/" + customer.OrgID + "/events"
	grants := "/api/v1/orgs/" + customer.OrgID + "/support-grants"

	for _, path := range []string{organizations, events} {
		if got := owner.Do("GET", path, nil); got.Status != 404 || got.Code() != "NOT_FOUND" {
			t.Fatalf("non-staff user %s: %d %s", path, got.Status, got.Body)
		}
		anonymous := &coretest.Client{T: t, Handler: h}
		if got := anonymous.Do("GET", path, nil); got.Status != 401 {
			t.Fatalf("without session %s: %d", path, got.Status)
		}
	}
	plainStaff := coretest.Login(t, app, h, staff.UserID)
	for _, path := range []string{organizations, events} {
		if got := plainStaff.Do("GET", path, nil); got.Status != 403 || got.Code() != "MFA_REQUIRED_FOR_STAFF" {
			t.Fatalf("staff without multi-factor %s: %d %s", path, got.Status, got.Body)
		}
	}
	enableMFA(t, app, staff.UserID)
	if got := plainStaff.Do("GET", organizations, nil); got.Status != 403 || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("session without multi-factor flag: %d %s", got.Status, got.Body)
	}
	agentClient := staffLogin(t, app, h, staff.UserID)

	got := agentClient.Do("GET", organizations, nil)
	var listing struct {
		Items []map[string]any `json:"items"`
	}
	got.JSON(t, &listing)
	if got.Status != 200 {
		t.Fatalf("organization list: %d %s", got.Status, got.Body)
	}
	found := false
	for _, item := range listing.Items {
		keys := make([]string, 0, len(item))
		for key := range item {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "agents,created_at,id,members,name,sites,slug,status" {
			t.Fatalf("unexpected fields in organization row: %v", keys)
		}
		if item["id"] == customer.OrgID {
			found = item["members"] == float64(1) && item["sites"] == float64(1) && item["agents"] == float64(1) && item["status"] == "active"
		}
	}
	if !found {
		t.Fatalf("customer organization is missing from the list or its counts are wrong: %s", got.Body)
	}
	for _, secret := range []string{hostname, customer.Email, sharedRoute, sharedClient, site.SiteID, agent.AgentID} {
		if bytes.Contains(got.Body, []byte(secret)) {
			t.Fatalf("organization list carries customer content: %q", secret)
		}
	}

	denied := func(client *coretest.Client, when string) {
		t.Helper()
		got := client.Do("GET", events, nil)
		if got.Status != 403 || got.Code() != "SUPPORT_GRANT_REQUIRED" || bytes.Contains(got.Body, []byte(sharedRoute)) {
			t.Fatalf("%s: %d %s", when, got.Status, got.Body)
		}
	}
	denied(agentClient, "without a grant")
	if got := agentClient.Do("GET", organizations+"/invalid/events", nil); got.Status != 404 {
		t.Fatalf("invalid organization ID: %d", got.Status)
	}
	if rows := audits(t, app, customer, "support.read"); len(rows) != 0 {
		t.Fatalf("rejected read left an audit record: %+v", rows)
	}

	reason := "Review for customer request 4821"
	for name, body := range map[string]map[string]any{
		"zero hours":     {"staff_email": staff.Email, "reason": reason, "hours": 0},
		"73 hours":       {"staff_email": staff.Email, "reason": reason, "hours": 73},
		"short reason":   {"staff_email": staff.Email, "reason": "tiny", "hours": 2},
		"long reason":    {"staff_email": staff.Email, "reason": strings.Repeat("g", 251), "hours": 2},
		"missing e-mail": {"reason": reason, "hours": 2},
		"ID in body":     {"staff_email": staff.Email, "reason": reason, "hours": 2, "staff_user_id": staff.UserID},
	} {
		if got := owner.Do("POST", grants, body); got.Status != 400 {
			t.Fatalf("%s was accepted: %d %s", name, got.Status, got.Body)
		}
	}
	for _, email := range []string{customer.Email, coretest.Email("missing")} {
		if got := owner.Do("POST", grants, map[string]any{"staff_email": email, "reason": reason, "hours": 2}); got.Status != 404 || got.Code() != "STAFF_UNKNOWN" {
			t.Fatalf("non-staff e-mail %s: %d %s", email, got.Status, got.Body)
		}
	}
	got = owner.Do("POST", grants, map[string]any{"staff_email": strings.ToUpper(staff.Email), "reason": reason, "hours": 2})
	var grant grantView
	got.JSON(t, &grant)
	if got.Status != 201 || !core.UUID.MatchString(grant.ID) || grant.StaffUserID != staff.UserID || grant.GrantedBy != customer.UserID || !grant.ExpiresAt.Equal(now.Add(2*time.Hour)) || !grant.Active {
		t.Fatalf("grant creation: %d %s", got.Status, got.Body)
	}
	if rows := audits(t, app, customer, "support.grant"); len(rows) != 1 || rows[0].ActorID != customer.UserID || !strings.Contains(rows[0].Summary, staff.UserID) || strings.Contains(rows[0].Summary, staff.Email) {
		t.Fatalf("grant audit record: %+v", rows)
	}

	got = agentClient.Do("GET", events, nil)
	var view struct {
		GrantID string           `json:"grant_id"`
		Items   []map[string]any `json:"items"`
	}
	got.JSON(t, &view)
	if got.Status != 200 || view.GrantID != grant.ID || len(view.Items) != 3 {
		t.Fatalf("read with a grant: %d %s", got.Status, got.Body)
	}
	if view.Items[0]["client_address"] != "203.0.113.0/24" || view.Items[1]["client_address"] != "2001:db8:1::/48" || view.Items[2]["client_address"] != "" || view.Items[0]["request_id"] != requestID(1) {
		t.Fatalf("address masking: %s", got.Body)
	}
	for _, secret := range []string{"subject_ref", "session_ref", sharedSubject, sharedSession, sharedClient, "2001:db8:1:2", "bystander-route", bystanderAgent.AgentID} {
		if bytes.Contains(got.Body, []byte(secret)) {
			t.Fatalf("support response contains %q", secret)
		}
	}
	if got := agentClient.Do("GET", organizations+"/"+bystander.OrgID+"/events", nil); got.Status != 403 || got.Code() != "SUPPORT_GRANT_REQUIRED" {
		t.Fatalf("grant also opened another organization: %d %s", got.Status, got.Body)
	}
	rows := audits(t, app, customer, "support.read")
	if len(rows) != 1 || rows[0].ActorType != "staff" || rows[0].ActorID != staff.UserID {
		t.Fatalf("support read audit record: %+v", rows)
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(rows[0].Summary), &summary); err != nil || summary["grant_id"] != grant.ID || summary["row_count"] != float64(3) || len(summary) != 2 {
		t.Fatalf("support read summary: %s", rows[0].Summary)
	}
	if rows := audits(t, app, bystander, "support.read"); len(rows) != 0 {
		t.Fatalf("an audit record was created in another organization: %+v", rows)
	}

	otherStaff := newStaff(t, app)
	enableMFA(t, app, otherStaff.UserID)
	denied(staffLogin(t, app, h, otherStaff.UserID), "another staff member")

	got = owner.Do("GET", grants, nil)
	var listed struct {
		Items []grantView `json:"items"`
	}
	got.JSON(t, &listed)
	if got.Status != 200 || len(listed.Items) != 1 || listed.Items[0].ID != grant.ID || !listed.Items[0].Active || listed.Items[0].Reason != reason || listed.Items[0].RevokedAt != nil {
		t.Fatalf("grant list: %d %s", got.Status, got.Body)
	}
	stranger := coretest.Login(t, app, h, bystander.UserID)
	if got := stranger.Do("DELETE", "/api/v1/orgs/"+bystander.OrgID+"/support-grants/"+grant.ID, nil); got.Status != 404 || got.Code() != "SUPPORT_GRANT_UNKNOWN" {
		t.Fatalf("another tenant revoked the grant: %d %s", got.Status, got.Body)
	}
	if got := stranger.Do("DELETE", grants+"/"+grant.ID, nil); got.Status != 404 {
		t.Fatalf("another tenant revoked through the customer path: %d", got.Status)
	}
	if got := agentClient.Do("GET", events, nil); got.Status != 200 {
		t.Fatalf("failed revocation attempt dropped the grant: %d", got.Status)
	}
	if got := owner.Do("DELETE", grants+"/invalid", nil); got.Status != 404 {
		t.Fatalf("invalid grant ID: %d", got.Status)
	}
	if got := owner.Do("DELETE", grants+"/"+grant.ID, nil); got.Status != 200 {
		t.Fatalf("grant revocation: %d %s", got.Status, got.Body)
	}
	if got := owner.Do("DELETE", grants+"/"+grant.ID, nil); got.Status != 404 {
		t.Fatalf("second revocation: %d", got.Status)
	}
	denied(agentClient, "after revocation")
	if rows := audits(t, app, customer, "support.revoke"); len(rows) != 1 || rows[0].ActorID != customer.UserID {
		t.Fatalf("revocation audit record: %+v", rows)
	}
	owner.Do("GET", grants, nil).JSON(t, &listed)
	if len(listed.Items) != 1 || listed.Items[0].Active || listed.Items[0].RevokedAt == nil {
		t.Fatalf("revoked grant appears active: %+v", listed.Items)
	}

	if got := owner.Do("POST", grants, map[string]any{"staff_email": staff.Email, "reason": reason, "hours": 1}); got.Status != 201 {
		t.Fatalf("second grant: %d %s", got.Status, got.Body)
	}
	if got := agentClient.Do("GET", events, nil); got.Status != 200 {
		t.Fatalf("read with the second grant: %d %s", got.Status, got.Body)
	}
	clock.Advance(11 * time.Minute)
	if got := owner.Do("POST", grants, map[string]any{"staff_email": staff.Email, "reason": reason, "hours": 1}); got.Status != 403 || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("grant was issued with a stale session: %d %s", got.Status, got.Body)
	}
	if got := agentClient.Do("GET", events, nil); got.Status != 403 || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("stale staff session: %d %s", got.Status, got.Body)
	}
	clock.Advance(48 * time.Minute)
	agentClient = staffLogin(t, app, h, staff.UserID)
	if got := agentClient.Do("GET", events, nil); got.Status != 200 {
		t.Fatalf("grant dropped at minute 59: %d %s", got.Status, got.Body)
	}
	clock.Advance(time.Minute)
	denied(agentClient, "after expiry")
	owner = coretest.Login(t, app, h, customer.UserID)
	owner.Do("GET", grants, nil).JSON(t, &listed)
	if len(listed.Items) != 2 || listed.Items[0].Active || listed.Items[1].Active {
		t.Fatalf("expired grant appears active: %+v", listed.Items)
	}
}

func TestMaskAddress(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.77": "203.0.113.0/24", "2001:db8:1:2:3:4:5:6": "2001:db8:1::/48", "::ffff:198.51.100.9": "198.51.100.0/24", "": "", "x": ""} {
		if got := maskAddress(in); got != want {
			t.Fatalf("for %q expected %q, got %q", in, want, got)
		}
	}
}
