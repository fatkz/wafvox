package manage

import (
	"net/http"

	"wafcore/internal/control/core"
	"wafcore/internal/waf"
)

const contractStatus = "local contract passed"

type Profile struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Transport string   `json:"transport"`
	Config    []string `json:"config"`
	Custom    bool     `json:"custom"`
}

var catalogue = []Profile{
	{ID: "cloudflare", Name: "Cloudflare WAF", Transport: "rest", Config: []string{"account_id", "zone_id", "list_id", "rule_id", "token_ref"}},
	{ID: "aws_waf", Name: "AWS WAFv2", Transport: "sdk", Config: []string{"scope", "region", "ip_set_name", "ip_set_id", "web_acl_id", "rule_id", "role_ref"}},
	{ID: "google_cloud_armor", Name: "Google Cloud Armor", Transport: "sdk", Config: []string{"project", "location", "group_name", "policy", "priority", "identity_ref"}},
	{ID: "azure_front_door", Name: "Azure Front Door WAF", Transport: "sdk", Config: []string{"tenant", "subscription", "resource_group", "policy_name", "rule_name", "identity_ref"}},
	{ID: "fastly_edge_acl", Name: "Fastly Edge ACL", Transport: "rest", Config: []string{"service_id", "acl_id", "condition_id", "token_ref"}},
	{ID: "akamai_client_lists", Name: "Akamai Client Lists", Transport: "sdk", Config: []string{"contract", "group", "list_id", "network", "policy", "edgegrid_ref"}},
	{ID: "oci_waf", Name: "Oracle Cloud Infrastructure WAF", Transport: "sdk", Config: []string{"region", "compartment_id", "network_address_list_id", "policy_id", "principal_ref"}},
	{ID: "tencent_edgeone", Name: "Tencent Cloud EdgeOne", Transport: "sdk", Config: []string{"zone_id", "ip_group_id", "rule_id", "credential_ref"}},
	{ID: "nginx_plus", Name: "NGINX Plus", Transport: "keyval", Config: []string{"cluster_id", "api_version", "zone_name", "location_id", "agent_identity_ref"}},
	{ID: "haproxy", Name: "HAProxy Runtime API", Transport: "local_socket", Config: []string{"node_pool", "socket_ref", "acl_ref", "frontend_id"}},
	{ID: "crowdsec", Name: "CrowdSec", Transport: "local_decision", Config: []string{"lapi_ref", "bouncer_scope", "identity_ref"}},
	{ID: "fortigate", Name: "FortiGate External Feed", Transport: "pull", Config: []string{"device_ref", "feed_id", "policy_ref", "refresh_seconds"}},
	{ID: "panos", Name: "Palo Alto PAN-OS EDL", Transport: "pull", Config: []string{"device_ref", "edl_name", "rule_ref", "refresh_seconds"}},
	{ID: "custom_rest", Name: "Custom REST connector", Transport: "rest", Config: []string{}, Custom: true},
	{ID: "custom_webhook", Name: "Custom webhook connector", Transport: "webhook", Config: []string{}, Custom: true},
	{ID: "custom_feed", Name: "Custom list feed", Transport: "pull", Config: []string{}, Custom: true},
}

func Catalogue() []Profile {
	out := make([]Profile, len(catalogue))
	for index, profile := range catalogue {
		out[index] = profile
		out[index].Config = append([]string{}, profile.Config...)
	}
	return out
}

type providerView struct {
	Profile
	Mode         string `json:"mode"`
	VerifiedLive bool   `json:"verified_live"`
	Status       string `json:"status"`
}

func (s *service) providers(w http.ResponseWriter, _ *http.Request, _ *core.Actor) {
	out := make([]providerView, 0, len(s.order))
	for _, profile := range s.order {
		profile.Config = append([]string{}, profile.Config...)
		out = append(out, providerView{Profile: profile, Mode: waf.ModeDryRun, VerifiedLive: false, Status: contractStatus})
	}
	core.JSON(w, http.StatusOK, map[string]any{"providers": out})
}
