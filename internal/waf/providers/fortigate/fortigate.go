package fortigate

import (
	"errors"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/feed/pull"
)

const (
	Provider = "fortigate"

	minRefresh  = 60
	maxRefresh  = 43200 * 60
	refreshStep = 60
)

func init() {
	waf.Register(Provider, New)
}

type settings struct {
	feedID     string
	devicesRef string
	policyRef  string
	refresh    time.Duration
}

func parse(cfg waf.Config) (settings, error) {
	if err := pull.Exact(cfg, Provider, "device_ref", "feed_id", "policy_ref", "refresh_seconds"); err != nil {
		return settings{}, err
	}
	out := settings{feedID: cfg.Settings["feed_id"], devicesRef: cfg.Settings["device_ref"], policyRef: cfg.Settings["policy_ref"]}
	if !feed.ValidID(out.feedID) {
		return settings{}, errors.New("feed_id must be a 3-64 character list ID starting with a lowercase letter")
	}
	refresh, ok := pull.Seconds(cfg.Settings["refresh_seconds"], minRefresh, maxRefresh, refreshStep)
	if !ok {
		return settings{}, errors.New("refresh_seconds must be between 60 and 2592000 and a multiple of 60")
	}
	out.refresh = refresh
	return out, nil
}

func Access(cfg waf.Config) (feedID, ref string, err error) {
	parsed, err := parse(cfg)
	if err != nil {
		return "", "", err
	}
	return parsed.feedID, parsed.devicesRef, nil
}

func New(cfg waf.Config, deps waf.Deps) (waf.Connector, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	parsed, err := parse(cfg)
	if err != nil {
		return nil, err
	}
	return pull.New(pull.Profile{
		Provider: Provider, Account: Provider + ":" + parsed.feedID, FeedID: parsed.feedID, DevicesRef: parsed.devicesRef, BindingRef: parsed.policyRef,
		Refresh: parsed.refresh, Scheme: "Basic", Scope: cfg.Scope,
		Limits: []waf.Limit{
			{Code: "POLICY_REQUIRED", Detail: "An external feed blocks no traffic unless it is used as an address in a firewall policy or a local-in policy."},
			{Code: "DEVICE_ENTRY_LIMIT", Detail: "The FortiOS external resource line limit depends on the model and is shared by all feeds (IP address: entry-level 300 000, mid-range 1 000 000, high-end 5 000 000 lines; file 32/64/128 MB). Lines over the limit are not loaded."},
			{Code: "REFRESH_GRANULARITY", Detail: "The FortiOS refresh interval is in minutes (1-43200); refresh_seconds must therefore be a multiple of 60, and the refresh is triggered between 0 and this interval."},
		},
	}, deps)
}
