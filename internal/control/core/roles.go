package core

const (
	RoleOwner     = "owner"
	RoleAdmin     = "admin"
	RoleAnalyst   = "security_analyst"
	RoleDeveloper = "developer"
	RolePublisher = "publisher"
	RoleReadOnly  = "read_only"
	RoleCustom    = "custom"
)

const (
	OrgRead       = "org.read"
	OrgUpdate     = "org.update"
	OrgDelete     = "org.delete"
	MemberRead    = "member.read"
	MemberInvite  = "member.invite"
	MemberUpdate  = "member.update"
	MemberRemove  = "member.remove"
	MemberRoles   = "member.roles"
	ProjectRead   = "project.read"
	ProjectWrite  = "project.write"
	SiteVerify    = "site.verify"
	AgentRead     = "agent.read"
	AgentEnroll   = "agent.enroll"
	AgentRevoke   = "agent.revoke"
	EventRead     = "event.read"
	EventExport   = "event.export"
	AuditRead     = "audit.read"
	KeyRead       = "apikey.read"
	KeyWrite      = "apikey.write"
	PolicyRead    = "policy.read"
	PolicyWrite   = "policy.write"
	PolicyPublish = "policy.publish"
	PolicyApprove = "policy.approve"
	SupportGrant  = "support.grant"

	ConnectorRead      = "connector.read"
	ConnectorWrite     = "connector.write"
	RestrictionRead    = "restriction.read"
	RestrictionApprove = "restriction.approve"
	EnforcementHalt    = "enforcement.halt"
	NetworkWide        = "restriction.network_wide"
)

var Roles = []string{RoleOwner, RoleAdmin, RoleAnalyst, RoleDeveloper, RolePublisher, RoleReadOnly}

var Permissions = []string{
	OrgRead, OrgUpdate, OrgDelete, MemberRead, MemberInvite, MemberUpdate, MemberRemove, MemberRoles, ProjectRead, ProjectWrite, SiteVerify,
	AgentRead, AgentEnroll, AgentRevoke, EventRead, EventExport, AuditRead, KeyRead, KeyWrite,
	PolicyRead, PolicyWrite, PolicyPublish, PolicyApprove, SupportGrant,
	ConnectorRead, ConnectorWrite, RestrictionRead, RestrictionApprove, EnforcementHalt, NetworkWide,
}

var KeyPermissions = []string{ProjectRead, AgentRead, EventRead, EventExport, AuditRead, PolicyRead, PolicyWrite, ConnectorRead, RestrictionRead}

type Area struct {
	Name        string   `json:"area"`
	Permissions []string `json:"permissions"`
}

var Areas = []Area{
	{"organization", []string{OrgRead, OrgUpdate, OrgDelete}},
	{"members", []string{MemberRead, MemberInvite, MemberUpdate, MemberRemove, MemberRoles}},
	{"projects_sites", []string{ProjectRead, ProjectWrite, SiteVerify}},
	{"agents", []string{AgentRead, AgentEnroll, AgentRevoke}},
	{"events_audit", []string{EventRead, EventExport, AuditRead, SupportGrant}},
	{"policies", []string{PolicyRead, PolicyWrite, PolicyPublish, PolicyApprove}},
	{"connectors_restrictions", []string{ConnectorRead, ConnectorWrite, RestrictionRead, RestrictionApprove, EnforcementHalt, NetworkWide}},
	{"keys", []string{KeyRead, KeyWrite}},
}

var OwnerOnly = []string{OrgDelete, NetworkWide}

var OrganizationWide = []string{OrgUpdate, OrgDelete, MemberInvite, MemberUpdate, MemberRemove, MemberRoles, KeyRead, KeyWrite, SupportGrant, NetworkWide}

var (
	matrix = map[string]map[string]bool{}
	known  = map[string]bool{}
	wide   = map[string]bool{}
)

func grant(role string, permissions ...string) {
	if matrix[role] == nil {
		matrix[role] = map[string]bool{}
	}
	for _, permission := range permissions {
		matrix[role][permission] = true
	}
}

func init() {
	for _, permission := range Permissions {
		known[permission] = true
	}
	for _, permission := range OrganizationWide {
		wide[permission] = true
	}
	grant(RoleOwner, Permissions...)
	for _, permission := range Permissions {
		if permission != OrgDelete && permission != NetworkWide {
			grant(RoleAdmin, permission)
		}
	}
	grant(RoleAnalyst, OrgRead, MemberRead, ProjectRead, AgentRead, EventRead, EventExport, AuditRead, PolicyRead, ConnectorRead, RestrictionRead)
	grant(RoleDeveloper, OrgRead, MemberRead, ProjectRead, ProjectWrite, AgentRead, AgentEnroll, EventRead, PolicyRead, PolicyWrite, ConnectorRead, ConnectorWrite, RestrictionRead)
	grant(RolePublisher, OrgRead, MemberRead, ProjectRead, AgentRead, EventRead, PolicyRead, PolicyWrite, PolicyPublish, ConnectorRead, RestrictionRead, RestrictionApprove)
	grant(RoleReadOnly, OrgRead, MemberRead, ProjectRead, AgentRead, EventRead, PolicyRead, ConnectorRead, RestrictionRead)
}

func Allowed(role, permission string) bool {
	return matrix[role][permission]
}

func ValidRole(role string) bool {
	return matrix[role] != nil
}

func ordered(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for _, permission := range Permissions {
		if set[permission] {
			out = append(out, permission)
		}
	}
	return out
}

func RolePermissions(role string) []string {
	if matrix[role] == nil {
		return nil
	}
	return ordered(matrix[role])
}

func Normalize(requested []string) ([]string, bool) {
	set := map[string]bool{}
	for _, permission := range requested {
		if !known[permission] {
			return nil, false
		}
		set[permission] = true
	}
	if len(set) == 0 {
		return nil, false
	}
	return ordered(set), true
}

func effectiveSet(role string, custom []string, environment string) map[string]bool {
	set := map[string]bool{}
	if role == RoleCustom {
		set[OrgRead] = true
		for _, permission := range custom {
			if known[permission] {
				set[permission] = true
			}
		}
	} else {
		for permission := range matrix[role] {
			set[permission] = true
		}
	}
	if environment != "" {
		for permission := range wide {
			delete(set, permission)
		}
	}
	return set
}

func Effective(role string, custom []string, environment string) []string {
	return ordered(effectiveSet(role, custom, environment))
}

func (a *Actor) Can(permission string) bool {
	if a.Permissions == nil && a.Kind != "api_key" {
		return Allowed(a.Role, permission)
	}
	return a.Permissions[permission]
}

func (a *Actor) Holds(permissions []string) bool {
	for _, permission := range permissions {
		if !a.Can(permission) {
			return false
		}
	}
	return true
}

func (a *Actor) PermissionList() []string {
	if a.Permissions == nil && a.Kind != "api_key" {
		return ordered(matrix[a.Role])
	}
	return ordered(a.Permissions)
}
