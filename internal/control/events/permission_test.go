package events

import (
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestPermissionMatrixForUserRoutes(t *testing.T) {
	app, _, h := setup(t, 0)
	tenant := coretest.NewTenant(t, app)
	site := coretest.NewSite(t, app, tenant, coretest.Unique("authz")+".example")
	agent := coretest.NewAgent(t, app, tenant, site)
	mustIngest(t, h, agent, sample(requestID(1), app.Now()))
	staff := newStaff(t, app)
	owner := coretest.Login(t, app, h, tenant.UserID)
	base := "/api/v1/orgs/" + tenant.OrgID
	shared, _ := export(t, owner, app, tenant.OrgID, "csv", "")
	read := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true, core.RoleDeveloper: true, core.RolePublisher: true, core.RoleReadOnly: true}
	exporting := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true, core.RoleAnalyst: true}
	support := map[string]bool{core.RoleOwner: true, core.RoleAdmin: true}
	window := map[string]any{"from": app.Now().Add(-time.Hour).Format(time.RFC3339), "to": app.Now().Add(time.Hour).Format(time.RFC3339), "format": "ndjson"}
	if len(core.Roles) != 6 {
		t.Fatalf("role list changed, the matrix must be updated: %v", core.Roles)
	}
	for _, role := range core.Roles {
		member := coretest.NewMember(t, app, tenant, role)
		client := coretest.Login(t, app, h, member.UserID)
		got := owner.Do("POST", base+"/support-grants", map[string]any{"staff_email": staff.Email, "reason": "authorization matrix test", "hours": 1})
		var revocable grantView
		got.JSON(t, &revocable)
		if got.Status != 201 {
			t.Fatalf("setup grant: %d %s", got.Status, got.Body)
		}
		routes := []struct {
			method, path string
			body         any
			allowed      bool
			status       int
		}{
			{"GET", base + "/events", nil, read[role], 200},
			{"GET", base + "/events/summary?window=1h", nil, read[role], 200},
			{"POST", base + "/exports", window, exporting[role], 201},
			{"GET", base + "/exports/" + shared.ID, nil, exporting[role], 200},
			{"POST", base + "/support-grants", map[string]any{"staff_email": staff.Email, "reason": "role test grant", "hours": 1}, support[role], 201},
			{"GET", base + "/support-grants", nil, support[role], 200},
			{"DELETE", base + "/support-grants/" + revocable.ID, nil, support[role], 200},
		}
		for _, route := range routes {
			got := client.Do(route.method, route.path, route.body)
			if route.allowed && got.Status != route.status {
				t.Fatalf("role %s on %s %s expected %d: %d %s", role, route.method, route.path, route.status, got.Status, got.Body)
			}
			if !route.allowed && (got.Status != 403 || got.Code() != "PERMISSION_DENIED") {
				t.Fatalf("role %s could do %s %s: %d %s", role, route.method, route.path, got.Status, got.Body)
			}
		}
	}
	outsider := coretest.Login(t, app, h, coretest.NewTenant(t, app).UserID)
	anonymous := &coretest.Client{T: t, Handler: h}
	for _, route := range [][2]string{{"GET", "/events"}, {"GET", "/events/summary?window=1h"}, {"POST", "/exports"}, {"GET", "/exports/" + shared.ID}, {"POST", "/support-grants"}, {"GET", "/support-grants"}, {"DELETE", "/support-grants/" + shared.ID}} {
		if got := outsider.Do(route[0], base+route[1], window); got.Status != 404 || got.Code() != "ORGANIZATION_UNKNOWN" {
			t.Fatalf("non-member user %s %s: %d %s", route[0], route[1], got.Status, got.Body)
		}
		if got := anonymous.Do(route[0], base+route[1], window); got.Status != 401 {
			t.Fatalf("without session %s %s: %d", route[0], route[1], got.Status)
		}
	}
	if rows := audits(t, app, tenant, "support.grant"); len(rows) != len(core.Roles)+2 {
		t.Fatalf("support grant audit record count: %d", len(rows))
	}
}
