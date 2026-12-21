package alerts

import (
	"net/http"

	"wafcore/internal/control/core"
)

type Actor = core.Actor

func permitted(actor *core.Actor, permission string) bool {
	return actor.Can(permission)
}

func canRead(actor *core.Actor) bool {
	return permitted(actor, core.AuditRead)
}

func canManage(actor *core.Actor) bool {
	return actor.Kind == "user" && (actor.Role == core.RoleOwner || actor.Role == core.RoleAdmin)
}

func scope(actor *core.Actor, allowed func(*core.Actor) bool) (string, error) {
	if actor == nil || !core.UUID.MatchString(actor.OrgID) {
		return "", reject(http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	}
	if !allowed(actor) {
		return "", reject(http.StatusForbidden, "PERMISSION_DENIED")
	}
	return actor.OrgID, nil
}

func actorID(actor *core.Actor) string {
	if actor.Kind == "api_key" {
		return actor.KeyID
	}
	return actor.UserID
}
