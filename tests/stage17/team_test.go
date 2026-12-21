package stage17

import (
	"net/http"
	"slices"
	"testing"

	"wafcore/tests/kit"
)

type teamRole struct {
	ID          string   `json:"id"`
	Permissions []string `json:"permissions"`
}

func teamCreated(t *testing.T, reply kit.Reply, want int) string {
	t.Helper()
	if reply.Status != want {
		t.Fatalf("status %d, want %d: %s", reply.Status, want, reply.Body)
	}
	var body struct {
		ID string `json:"id"`
	}
	kit.JSON(t, reply, &body)
	return body.ID
}

func teamExpect(t *testing.T, what string, reply kit.Reply, status int, code string) {
	t.Helper()
	if reply.Status != status || reply.Code() != code {
		t.Fatalf("%s: expected %d %q, saw %d %s", what, status, code, reply.Status, reply.Body)
	}
}

func teamJoin(t *testing.T, owner *kit.Panel, body map[string]any) *kit.Panel {
	t.Helper()
	email := kit.UniqueEmail("teammate")
	body["email"] = email
	teamExpect(t, "invitation", owner.Do("POST", owner.Org("/invitations"), body), http.StatusCreated, "")
	member := kit.NewPanel(t)
	token := kit.MailToken(t, email, "invitation")
	teamExpect(t, "registration", member.Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "Team Mate", "password": kit.PanelPassword}), http.StatusCreated, "")
	if reply := member.Login(email, kit.PanelPassword); reply.Status != http.StatusOK {
		t.Fatalf("member login: %d %s", reply.Status, reply.Body)
	}
	member.OrgID = owner.OrgID
	member.Refresh()
	return member
}

func TestTeamCustomRoleScopedToOneEnvironmentThroughTheStack(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	owner := lab.Panel
	staging := teamCreated(t, owner.Do("POST", owner.Org("/projects/"+lab.Project+"/environments"), map[string]string{"name": "staging", "kind": "staging"}), http.StatusCreated)
	other := teamCreated(t, owner.Do("POST", owner.Org("/environments/"+staging+"/sites"), map[string]string{"name": "other", "hostname": "other.example.com", "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop"}), http.StatusCreated)

	reader := owner.Do("POST", owner.Org("/roles"), map[string]any{"name": "Events and restrictions reader", "description": "Read only, one environment", "permissions": []string{"event.read", "restriction.read", "project.read", "agent.read"}})
	var role teamRole
	kit.JSON(t, reader, &role)
	if reader.Status != http.StatusCreated || role.ID == "" {
		t.Fatalf("custom role: %d %s", reader.Status, reader.Body)
	}
	member := teamJoin(t, owner, map[string]any{"role_id": role.ID, "environment_id": lab.Environment})

	var standing struct {
		Role          string   `json:"role"`
		RoleName      string   `json:"role_name"`
		EnvironmentID *string  `json:"environment_id"`
		Permissions   []string `json:"permissions"`
	}
	kit.JSON(t, member.Do("GET", member.Org(""), nil), &standing)
	if standing.Role != "custom" || standing.RoleName != "Events and restrictions reader" || standing.EnvironmentID == nil || *standing.EnvironmentID != lab.Environment ||
		!slices.Equal(standing.Permissions, []string{"org.read", "project.read", "agent.read", "event.read", "restriction.read"}) {
		t.Fatalf("member standing: %+v", standing)
	}
	var session struct {
		Memberships []struct {
			OrganizationID string   `json:"organization_id"`
			Permissions    []string `json:"permissions"`
			EnvironmentID  *string  `json:"environment_id"`
		} `json:"memberships"`
	}
	kit.JSON(t, member.Do("GET", "/api/v1/auth/session", nil), &session)
	if len(session.Memberships) != 1 || !slices.Equal(session.Memberships[0].Permissions, standing.Permissions) || session.Memberships[0].EnvironmentID == nil {
		t.Fatalf("session does not carry the effective permissions: %+v", session)
	}

	for _, path := range []string{"/agents", "/agents?site=" + lab.Site} {
		reply := member.Do("GET", member.Org(path), nil)
		var agents []struct {
			ID     string `json:"id"`
			SiteID string `json:"site_id"`
		}
		kit.JSON(t, reply, &agents)
		if reply.Status != http.StatusOK || len(agents) == 0 {
			t.Fatalf("scoped member agents %s: %d %s", path, reply.Status, reply.Body)
		}
		for _, agent := range agents {
			if agent.SiteID != lab.Site {
				t.Fatalf("scoped member sees an agent of another environment: %s", reply.Body)
			}
		}
	}
	teamExpect(t, "site of another environment", member.Do("GET", member.Org("/sites/"+other), nil), http.StatusNotFound, "SITE_UNKNOWN")
	teamExpect(t, "sites of another environment", member.Do("GET", member.Org("/environments/"+staging+"/sites"), nil), http.StatusNotFound, "ENVIRONMENT_UNKNOWN")
	teamExpect(t, "own site", member.Do("GET", member.Org("/sites/"+lab.Site), nil), http.StatusOK, "")
	var environments []struct {
		ID string `json:"id"`
	}
	kit.JSON(t, member.Do("GET", member.Org("/projects/"+lab.Project+"/environments"), nil), &environments)
	if len(environments) != 1 || environments[0].ID != lab.Environment {
		t.Fatalf("scoped member environments: %+v", environments)
	}
	var events struct {
		Items []struct {
			EnvironmentID string `json:"environment_id"`
		} `json:"items"`
	}
	kit.JSON(t, member.Do("GET", member.Org("/events?limit=200&environment="+staging), nil), &events)
	for _, item := range events.Items {
		if item.EnvironmentID != lab.Environment {
			t.Fatalf("scoped member sees an event of another environment: %+v", item)
		}
	}
	teamExpect(t, "restriction list", member.Do("GET", "/management/v1/restrictions", nil), http.StatusOK, "")

	writes := []struct {
		name, method, path string
		body               any
	}{
		{"site creation", "POST", member.Org("/environments/" + lab.Environment + "/sites"), map[string]string{"name": "extra", "hostname": "extra.example.com", "profile": "inline", "origin_url": "https://shop:8443"}},
		{"organization rename", "PATCH", member.Org(""), map[string]string{"name": "Taken over"}},
		{"invitation", "POST", member.Org("/invitations"), map[string]string{"email": kit.UniqueEmail("x"), "role": "read_only"}},
		{"role creation", "POST", member.Org("/roles"), map[string]any{"name": "Mine", "permissions": []string{"event.read"}}},
		{"event export", "POST", member.Org("/exports"), map[string]string{"format": "csv"}},
		{"restriction preview", "POST", "/management/v1/restrictions/preview", map[string]string{"site_id": lab.Site}},
		{"policy draft", "PUT", lab.Policy("/draft/routes/x"), map[string]any{"revision": 1}},
		{"own role change", "PATCH", member.Org("/members/" + member.UserID), map[string]string{"role": "admin"}},
	}
	for _, item := range writes {
		teamExpect(t, item.name, member.Do(item.method, item.path, item.body), http.StatusForbidden, "PERMISSION_DENIED")
	}

	teamExpect(t, "role edit", owner.Do("PATCH", owner.Org("/roles/"+role.ID), map[string]any{"permissions": []string{"event.read", "restriction.read", "project.read", "agent.read", "audit.read"}}), http.StatusOK, "")
	teamExpect(t, "organisation-wide alert rules", member.Do("GET", member.Org("/alert-rules"), nil), http.StatusForbidden, "ENVIRONMENT_SCOPE_DENIED")
	teamExpect(t, "organisation-wide audit trail", member.Do("GET", member.Org("/audit"), nil), http.StatusForbidden, "PERMISSION_DENIED")
	teamExpect(t, "role in use", owner.Do("DELETE", owner.Org("/roles/"+role.ID), nil), http.StatusConflict, "ROLE_IN_USE")
}

func TestTeamEscalationAttemptsAreRefusedThroughTheStack(t *testing.T) {
	owner := kit.SignUp(t, "Team Escalation")
	admin := teamJoin(t, owner, map[string]any{"role": "admin"})
	teamExpect(t, "admin grants organization deletion", admin.Do("POST", admin.Org("/roles"), map[string]any{"name": "Deleter", "permissions": []string{"event.read", "org.delete"}}), http.StatusForbidden, "OWNER_REQUIRED")
	manager := owner.Do("POST", owner.Org("/roles"), map[string]any{"name": "Role manager", "permissions": []string{"member.read", "member.roles", "member.invite", "member.update", "event.read"}})
	var role teamRole
	kit.JSON(t, manager, &role)
	if manager.Status != http.StatusCreated {
		t.Fatalf("manager role: %d %s", manager.Status, manager.Body)
	}
	managerPanel := teamJoin(t, owner, map[string]any{"role_id": role.ID})
	teamExpect(t, "wider role", managerPanel.Do("POST", managerPanel.Org("/roles"), map[string]any{"name": "Wider", "permissions": []string{"event.read", "policy.write"}}), http.StatusForbidden, "PERMISSION_ESCALATION")
	teamExpect(t, "widening own role", managerPanel.Do("PATCH", managerPanel.Org("/roles/"+role.ID), map[string]any{"permissions": []string{"member.read", "member.roles", "member.invite", "member.update", "event.read", "event.export"}}), http.StatusForbidden, "PERMISSION_ESCALATION")
	teamExpect(t, "inviting a wider built-in role", managerPanel.Do("POST", managerPanel.Org("/invitations"), map[string]string{"email": kit.UniqueEmail("x"), "role": "read_only"}), http.StatusForbidden, "PERMISSION_ESCALATION")
	teamExpect(t, "changing an admin", managerPanel.Do("PATCH", managerPanel.Org("/members/"+admin.UserID), map[string]string{"role_id": role.ID}), http.StatusForbidden, "PERMISSION_ESCALATION")
	teamExpect(t, "changing the owner", managerPanel.Do("PATCH", managerPanel.Org("/members/"+owner.UserID), map[string]string{"role_id": role.ID}), http.StatusForbidden, "OWNER_REQUIRED")
	teamExpect(t, "changing own role", managerPanel.Do("PATCH", managerPanel.Org("/members/"+managerPanel.UserID), map[string]string{"role": "read_only"}), http.StatusForbidden, "SELF_ROLE_CHANGE")
	teamExpect(t, "scoping the owner", owner.Do("PATCH", owner.Org("/members/"+owner.UserID), map[string]any{"environment_id": nil}), http.StatusForbidden, "SELF_ROLE_CHANGE")
	teamExpect(t, "editing a built-in role", owner.Do("PATCH", owner.Org("/roles/admin"), map[string]string{"name": "Changed"}), http.StatusConflict, "ROLE_BUILT_IN")
}
