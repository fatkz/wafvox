package stage13

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"wafcore/tests/kit"
)

var commercialWords = []string{"plan", "plans", "subscription", "trial", "quota", "quotas", "limits", "billing", "invoice", "invoices", "payment", "price", "seats"}

func keysOf(t *testing.T, reply kit.Reply) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(reply.Body, &body); err != nil {
		t.Fatalf("response is not an object (status %d): %v", reply.Status, err)
	}
	return body
}

func TestBillingRoleIsRefusedForInvitationsAndMembers(t *testing.T) {
	owner := kit.SignUp(t, "Open One")
	invited := owner.Do("POST", owner.Org("/invitations"), map[string]string{"email": kit.UniqueEmail("billing"), "role": "billing"})
	if invited.Status != http.StatusBadRequest || invited.Code() != "ROLE_INVALID" {
		t.Fatalf("an invitation with the removed role: %d %s", invited.Status, invited.Body)
	}
	member := owner.Invite("developer")
	changed := owner.Do("PATCH", owner.Org("/members/"+member.UserID), map[string]string{"role": "billing"})
	if changed.Status != http.StatusBadRequest || changed.Code() != "ROLE_INVALID" {
		t.Fatalf("a member change to the removed role: %d %s", changed.Status, changed.Body)
	}
	if kept := owner.Do("PATCH", owner.Org("/members/"+member.UserID), map[string]string{"role": "read_only"}); kept.Status != http.StatusOK {
		t.Fatalf("a member change to an existing role: %d %s", kept.Status, kept.Body)
	}
	list := owner.Do("GET", owner.Org("/members"), nil)
	if list.Status != http.StatusOK || strings.Contains(string(list.Body), "billing") {
		t.Fatalf("member list still names the removed role: %d %s", list.Status, list.Body)
	}
	pending := owner.Do("GET", owner.Org("/invitations"), nil)
	if pending.Status != http.StatusOK || strings.Contains(string(pending.Body), "billing") {
		t.Fatalf("a refused invitation was stored: %d %s", pending.Status, pending.Body)
	}
	session := member.Do("GET", "/api/v1/auth/session", nil)
	if session.Status != http.StatusOK || strings.Contains(string(session.Body), "billing") {
		t.Fatalf("session information names the removed role or a billing permission: %d %s", session.Status, session.Body)
	}
}

func TestNoPlanLimitQuotaOrPaymentRouteExists(t *testing.T) {
	owner := kit.SignUp(t, "Open Two")
	staff := kit.Staff(t, "operator")
	anonymous := kit.NewPanel(t)
	absent := func(who string, p *kit.Panel, method, path string) {
		t.Helper()
		var body any
		if method != http.MethodGet {
			body = map[string]any{}
		}
		reply := p.Do(method, path, body)
		if reply.Status != http.StatusNotFound && reply.Status != http.StatusMethodNotAllowed {
			t.Errorf("%s %s %s answered %d: %s", who, method, path, reply.Status, reply.Body)
		}
	}
	for _, name := range []string{"limits", "usage", "quota", "quotas", "plan", "plans", "subscription", "subscriptions", "billing", "invoices", "payment-methods", "checkout", "portal", "entitlements"} {
		for _, method := range []string{"GET", "PUT", "POST"} {
			absent("owner", owner, method, owner.Org("/"+name))
		}
	}
	for _, path := range []string{"/api/v1/platform/limits/profiles", "/api/v1/platform/organizations/" + owner.OrgID + "/limits", "/api/v1/platform/organizations/" + owner.OrgID + "/subscription", "/api/v1/platform/plans", "/api/v1/platform/billing", "/api/v1/platform/invoices"} {
		for _, method := range []string{"GET", "PUT", "POST"} {
			absent("staff", staff, method, path)
		}
	}
	for _, path := range []string{"/api/v1/plans", "/api/v1/pricing", "/api/v1/billing/webhook", "/api/v1/webhooks/paddle", "/api/v1/webhooks/payments", "/api/v1/checkout"} {
		for _, method := range []string{"GET", "POST"} {
			absent("anonymous", anonymous, method, path)
		}
	}
	if known := staff.Do("GET", "/api/v1/platform/organizations", nil); known.Status != http.StatusOK {
		t.Fatalf("setup: the staff session does not reach an existing staff route, so the 404 answers above prove nothing: %d %s", known.Status, known.Body)
	}
}

func TestAnOrganisationIsNotCappedByAnyPlan(t *testing.T) {
	owner := kit.SignUp(t, "Open Three")
	created := func(what string, reply kit.Reply) string {
		t.Helper()
		if reply.Status != http.StatusCreated {
			t.Fatalf("%s was refused: %d %s", what, reply.Status, reply.Body)
		}
		id, _ := keysOf(t, reply)["id"].(string)
		return id
	}
	first := ""
	for index := 0; index < 30; index++ {
		id := created(fmt.Sprintf("project %d", index+1), owner.Do("POST", owner.Org("/projects"), map[string]string{"name": fmt.Sprintf("project-%02d", index+1)}))
		if first == "" {
			first = id
		}
	}
	for index := 0; index < 20; index++ {
		created(fmt.Sprintf("environment %d", index+1), owner.Do("POST", owner.Org("/projects/"+first+"/environments"), map[string]string{"name": fmt.Sprintf("env-%02d", index+1), "kind": "test"}))
	}
	for index := 0; index < 8; index++ {
		created(fmt.Sprintf("management key %d", index+1), owner.Do("POST", owner.Org("/api-keys"), map[string]any{"name": fmt.Sprintf("key-%d", index+1), "permissions": []string{"audit.read"}, "expires_in_days": 7}))
	}
	for index := 0; index < 8; index++ {
		created(fmt.Sprintf("invitation %d", index+1), owner.Do("POST", owner.Org("/invitations"), map[string]string{"email": kit.UniqueEmail("guest"), "role": "read_only"}))
	}
	organisation := owner.Do("GET", owner.Org(""), nil)
	session := owner.Do("GET", "/api/v1/auth/session", nil)
	if organisation.Status != http.StatusOK || session.Status != http.StatusOK {
		t.Fatalf("organisation %d, session %d", organisation.Status, session.Status)
	}
	for name, reply := range map[string]kit.Reply{"organisation": organisation, "session": session} {
		for key := range keysOf(t, reply) {
			for _, word := range commercialWords {
				if key == word || strings.HasPrefix(key, word+"_") || strings.HasSuffix(key, "_"+word) {
					t.Errorf("%s answer carries a commercial field %q", name, key)
				}
			}
		}
	}
}
