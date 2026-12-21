package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"wafcore/internal/waf"
)

const (
	discoverPage  = 50
	discoverPages = 4

	KindAccount = "account"
	KindZone    = "zone"
	KindList    = "list"
	KindRule    = "rule"
)

var discoverDetails = map[string]string{
	"ACCOUNTS_NOT_READABLE": "The token cannot list accounts; type the account id or grant Account Settings Read.",
	"ZONES_NOT_READABLE":    "The token cannot list the zones of this account; type the zone id or grant Zone Read.",
	"LISTS_NOT_READABLE":    "The token cannot list the lists of this account; type the list id or grant Account Filter Lists Read.",
	"RULES_NOT_READABLE":    "The token cannot read the custom rules of this zone; type the rule id or grant Zone WAF Read.",
	"RULES_NOT_FOUND":       "The zone has no custom rule set yet; create the dedicated block rule first.",
	"ACCOUNT_ID_REQUIRED":   "Pick or type the account id to list its zones and lists.",
	"ZONE_ID_REQUIRED":      "Pick or type the zone id to list its custom rules.",
}

func init() {
	waf.RegisterDiscovery(Provider, Discover)
}

func baseOf(endpoint string) (string, error) {
	if endpoint == "" {
		return apiRoot, nil
	}
	local, err := url.Parse(endpoint)
	if err != nil || (local.Scheme != "http" && local.Scheme != "https") || local.Host == "" || local.User != nil || local.RawQuery != "" || local.Fragment != "" {
		return "", errors.New("local test address is invalid")
	}
	return strings.TrimRight(local.String(), "/"), nil
}

type found struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Kind       string `json:"kind"`
	Items      *int   `json:"num_items"`
	References *int   `json:"num_referencing_filters"`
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
	case "AUTH_REJECTED":
		d.issue(denied)
	case "NOT_FOUND":
		if missing == "" {
			missing = denied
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

func (d *discovery) pages(ctx context.Context, path string, query url.Values, visit func(batch []found)) error {
	for page := 1; page <= discoverPages; page++ {
		var batch []found
		paged := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(discoverPage)}}
		for key, values := range query {
			paged[key] = values
		}
		if _, err := d.c.call(ctx, http.MethodGet, path, paged, nil, false, &batch); err != nil {
			return err
		}
		visit(batch)
		if len(batch) < discoverPage {
			return nil
		}
	}
	d.out.Truncated = true
	return nil
}

func Discover(ctx context.Context, settings map[string]string, deps waf.Deps) (waf.Discovery, error) {
	ref := settings["token_ref"]
	if !waf.SecretRef(ref) {
		return waf.Discovery{}, waf.Fail(waf.Rejected, "TOKEN_REF_REQUIRED")
	}
	account, zone := settings["account_id"], settings["zone_id"]
	if account != "" && !hexID.MatchString(account) || zone != "" && !hexID.MatchString(zone) {
		return waf.Discovery{}, waf.Fail(waf.Rejected, "SETTINGS_INVALID")
	}
	base, err := baseOf(deps.Endpoint)
	if err != nil {
		return waf.Discovery{}, waf.Fail(waf.Rejected, "ENDPOINT_INVALID")
	}
	d := &discovery{c: &connector{account: account, zone: zone, tokenRef: ref, base: base, deps: deps}}
	if account == "" {
		err := d.pages(ctx, "/accounts", nil, func(batch []found) {
			for _, item := range batch {
				if hexID.MatchString(item.ID) {
					d.out.Resources = append(d.out.Resources, waf.Resource{Kind: KindAccount, ID: item.ID, Name: item.Name, Selectable: true, Settings: map[string]string{"account_id": item.ID}})
				}
			}
		})
		if err := d.settle(err, "ACCOUNTS_NOT_READABLE", ""); err != nil {
			return waf.Discovery{}, err
		}
		d.issue("ACCOUNT_ID_REQUIRED")
	} else {
		err := d.pages(ctx, "/zones", url.Values{"account.id": {account}}, func(batch []found) {
			for _, item := range batch {
				if hexID.MatchString(item.ID) {
					d.out.Resources = append(d.out.Resources, waf.Resource{Kind: KindZone, ID: item.ID, Name: item.Name, Detail: item.Status, Selectable: true, Settings: map[string]string{"zone_id": item.ID}})
				}
			}
		})
		if err := d.settle(err, "ZONES_NOT_READABLE", ""); err != nil {
			return waf.Discovery{}, err
		}
		var lists []found
		_, err = d.c.call(ctx, http.MethodGet, "/accounts/"+account+"/rules/lists", nil, nil, false, &lists)
		if err := d.settle(err, "LISTS_NOT_READABLE", ""); err != nil {
			return waf.Discovery{}, err
		}
		for _, item := range lists {
			if !hexID.MatchString(item.ID) {
				continue
			}
			detail := item.Kind + " list"
			if item.Items != nil {
				detail += ", " + strconv.Itoa(*item.Items) + " items"
			}
			if item.References != nil {
				detail += ", referenced by " + strconv.Itoa(*item.References) + " rules"
			}
			d.out.Resources = append(d.out.Resources, waf.Resource{Kind: KindList, ID: item.ID, Name: item.Name, Detail: detail, Selectable: item.Kind == "ip", Settings: map[string]string{"list_id": item.ID}})
		}
	}
	if zone == "" {
		d.issue("ZONE_ID_REQUIRED")
	} else {
		var ruleset struct {
			Rules []struct {
				ID          string `json:"id"`
				Action      string `json:"action"`
				Enabled     *bool  `json:"enabled"`
				Expression  string `json:"expression"`
				Description string `json:"description"`
			} `json:"rules"`
		}
		_, err := d.c.call(ctx, http.MethodGet, "/zones/"+zone+"/rulesets/phases/"+phase+"/entrypoint", nil, nil, false, &ruleset)
		if err := d.settle(err, "RULES_NOT_READABLE", "RULES_NOT_FOUND"); err != nil {
			return waf.Discovery{}, err
		}
		for _, rule := range ruleset.Rules {
			if !hexID.MatchString(rule.ID) {
				continue
			}
			enabled := rule.Enabled == nil || *rule.Enabled
			state := "enabled"
			if !enabled {
				state = "disabled"
			}
			name := rule.Description
			if name == "" {
				name = rule.ID
			}
			d.out.Resources = append(d.out.Resources, waf.Resource{Kind: KindRule, ID: rule.ID, Name: name, Detail: rule.Action + ", " + state + ": " + rule.Expression, Selectable: rule.Action == "block" && enabled, Settings: map[string]string{"rule_id": rule.ID}})
		}
	}
	if d.attempted > 0 && d.failed == d.attempted {
		return waf.Discovery{}, d.first
	}
	return d.out, nil
}
