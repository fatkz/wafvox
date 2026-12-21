package awswaf

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"wafcore/internal/waf"
)

const (
	discoverPage  = 100
	discoverPages = 2

	KindIPSet  = "ip_set"
	KindWebACL = "web_acl"
	KindRule   = "rule"
)

var discoverDetails = map[string]string{
	"IP_SETS_NOT_READABLE":  "The credential cannot list IP sets; type the IP set name and id or grant wafv2:ListIPSets.",
	"WEB_ACLS_NOT_READABLE": "The credential cannot list web ACLs; type the web ACL as <name>/<id> or grant wafv2:ListWebACLs.",
	"RULES_NOT_READABLE":    "The credential cannot read the web ACL; type the rule name or grant wafv2:GetWebACL.",
	"WEB_ACL_NOT_FOUND":     "The web ACL was not found in this scope and region.",
	"WEB_ACL_ID_REQUIRED":   "Pick or type the web ACL to list its rules.",
}

func init() {
	waf.RegisterDiscovery(Provider, Discover)
}

func endpointOf(region, endpoint string) (string, error) {
	if endpoint != "" {
		local, err := url.Parse(endpoint)
		if err != nil || (local.Scheme != "http" && local.Scheme != "https") || local.Host == "" || local.User != nil || local.RawQuery != "" || local.Fragment != "" {
			return "", errors.New("local test address is invalid")
		}
		return strings.TrimRight(local.String(), "/") + "/", nil
	}
	suffix := ".amazonaws.com/"
	if strings.HasPrefix(region, "cn-") {
		suffix = ".amazonaws.com.cn/"
	}
	return "https://" + service + "." + region + suffix, nil
}

func aclOf(value, region, scope string) (string, string, bool) {
	if short := aclShort.FindStringSubmatch(value); short != nil {
		return short[1], short[2], true
	}
	area := "regional"
	if scope == scopeCloudFront {
		area = "global"
	}
	if full := aclARN.FindStringSubmatch(value); full != nil && full[2] == region && full[3] == area {
		return full[4], full[5], true
	}
	return "", "", false
}

type summary struct {
	Name        string `json:"Name"`
	ID          string `json:"Id"`
	Description string `json:"Description"`
}

type listInput struct {
	Scope      string `json:"Scope"`
	Limit      int    `json:"Limit"`
	NextMarker string `json:"NextMarker,omitempty"`
}

type discovery struct {
	c         *connector
	out       waf.Discovery
	attempted int
	failed    int
	first     error
}

func (d *discovery) issue(code string) {
	d.out.Issues = append(d.out.Issues, waf.Limit{Code: code, Detail: discoverDetails[code]})
}

func (d *discovery) settle(err error, denied, missing string) error {
	d.attempted++
	switch waf.CodeOf(err) {
	case "":
		return nil
	case "ACCESS_DENIED":
		d.issue(denied)
	case "NOT_FOUND":
		if missing == "" {
			return err
		}
		d.issue(missing)
	default:
		return err
	}
	d.failed++
	if d.first == nil {
		d.first = err
	}
	return nil
}

func (d *discovery) list(ctx context.Context, operation string, pick func(page []byte) ([]summary, string, error)) ([]summary, error) {
	var all []summary
	marker := ""
	for range discoverPages {
		var raw json.RawMessage
		if err := d.c.call(ctx, operation, listInput{Scope: d.c.scope, Limit: discoverPage, NextMarker: marker}, &raw, false); err != nil {
			return nil, err
		}
		items, next, err := pick(raw)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if next == "" || len(items) == 0 {
			return all, nil
		}
		marker = next
	}
	d.out.Truncated = true
	return all, nil
}

func Discover(ctx context.Context, settings map[string]string, deps waf.Deps) (waf.Discovery, error) {
	ref, scope, region := settings["role_ref"], settings["scope"], settings["region"]
	switch {
	case !waf.SecretRef(ref):
		return waf.Discovery{}, waf.Fail(waf.Rejected, "ROLE_REF_REQUIRED")
	case scope != scopeRegional && scope != scopeCloudFront:
		return waf.Discovery{}, waf.Fail(waf.Rejected, "SCOPE_REQUIRED")
	case !regionShape.MatchString(region):
		return waf.Discovery{}, waf.Fail(waf.Rejected, "REGION_REQUIRED")
	case scope == scopeCloudFront && region != globalRegion:
		return waf.Discovery{}, waf.Fail(waf.Rejected, "REGION_INVALID")
	}
	chosen, present := settings["web_acl_id"]
	aclName, aclID, valid := aclOf(chosen, region, scope)
	if present && !valid {
		return waf.Discovery{}, waf.Fail(waf.Rejected, "SETTINGS_INVALID")
	}
	endpoint, err := endpointOf(region, deps.Endpoint)
	if err != nil {
		return waf.Discovery{}, waf.Fail(waf.Rejected, "ENDPOINT_INVALID")
	}
	d := &discovery{c: &connector{scope: scope, region: region, roleRef: ref, endpoint: endpoint, deps: deps}}
	sets, err := d.list(ctx, "ListIPSets", func(page []byte) ([]summary, string, error) {
		var out struct {
			IPSets     []summary `json:"IPSets"`
			NextMarker string    `json:"NextMarker"`
		}
		if decode(page, &out, false) != nil {
			return nil, "", waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		return out.IPSets, out.NextMarker, nil
	})
	if err := d.settle(err, "IP_SETS_NOT_READABLE", ""); err != nil {
		return waf.Discovery{}, err
	}
	for _, set := range sets {
		if nameShape.MatchString(set.Name) && uuidShape.MatchString(set.ID) {
			d.out.Resources = append(d.out.Resources, waf.Resource{Kind: KindIPSet, ID: set.ID, Name: set.Name, Detail: set.Description, Selectable: true, Settings: map[string]string{"ip_set_id": set.ID, "ip_set_name": set.Name}})
		}
	}
	acls, err := d.list(ctx, "ListWebACLs", func(page []byte) ([]summary, string, error) {
		var out struct {
			WebACLs    []summary `json:"WebACLs"`
			NextMarker string    `json:"NextMarker"`
		}
		if decode(page, &out, false) != nil {
			return nil, "", waf.Fail(waf.Temporary, "RESPONSE_INVALID")
		}
		return out.WebACLs, out.NextMarker, nil
	})
	if err := d.settle(err, "WEB_ACLS_NOT_READABLE", ""); err != nil {
		return waf.Discovery{}, err
	}
	for _, acl := range acls {
		if nameShape.MatchString(acl.Name) && uuidShape.MatchString(acl.ID) {
			d.out.Resources = append(d.out.Resources, waf.Resource{Kind: KindWebACL, ID: acl.ID, Name: acl.Name, Detail: acl.Description, Selectable: true, Settings: map[string]string{"web_acl_id": acl.Name + "/" + acl.ID}})
		}
	}
	if !present {
		d.issue("WEB_ACL_ID_REQUIRED")
	} else {
		var out struct {
			WebACL *struct {
				Rules []aclRule `json:"Rules"`
			} `json:"WebACL"`
		}
		err := d.c.call(ctx, "GetWebACL", setRef{Name: aclName, Scope: scope, ID: aclID}, &out, false)
		if err := d.settle(err, "RULES_NOT_READABLE", "WEB_ACL_NOT_FOUND"); err != nil {
			return waf.Discovery{}, err
		}
		if out.WebACL != nil {
			for _, rule := range out.WebACL.Rules {
				if !nameShape.MatchString(rule.Name) {
					continue
				}
				action := "rule group"
				for key := range rule.Action {
					action = strings.ToLower(key)
				}
				blocking := len(rule.Action) == 1 && rule.Action["Block"] != nil && string(rule.Action["Block"]) != "null"
				d.out.Resources = append(d.out.Resources, waf.Resource{Kind: KindRule, ID: rule.Name, Name: rule.Name, Detail: action, Selectable: blocking, Settings: map[string]string{"rule_id": rule.Name}})
			}
		}
	}
	if d.attempted > 0 && d.failed == d.attempted {
		return waf.Discovery{}, d.first
	}
	return d.out, nil
}
