package customfeed

import (
	"errors"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
	"wafcore/internal/waf/feed/pull"
)

const (
	Provider = "custom_feed"

	minRefresh = 10
	maxRefresh = 30 * 24 * 3600
)

func init() {
	waf.Register(Provider, New)
}

type settings struct {
	feedID       string
	consumersRef string
	refresh      time.Duration
}

func parse(cfg waf.Config) (settings, error) {
	if err := pull.Exact(cfg, Provider, "consumer_ref", "feed_id", "refresh_seconds"); err != nil {
		return settings{}, err
	}
	out := settings{feedID: cfg.Settings["feed_id"], consumersRef: cfg.Settings["consumer_ref"]}
	if !feed.ValidID(out.feedID) {
		return settings{}, errors.New("feed_id must be a 3-64 character list ID starting with a lowercase letter")
	}
	refresh, ok := pull.Seconds(cfg.Settings["refresh_seconds"], minRefresh, maxRefresh, 1)
	if !ok {
		return settings{}, errors.New("refresh_seconds must be between 10 and 2592000")
	}
	out.refresh = refresh
	return out, nil
}

func Access(cfg waf.Config) (feedID, ref string, err error) {
	parsed, err := parse(cfg)
	if err != nil {
		return "", "", err
	}
	return parsed.feedID, parsed.consumersRef, nil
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
		Provider: Provider, Account: Provider + ":" + parsed.feedID, FeedID: parsed.feedID, DevicesRef: parsed.consumersRef,
		Refresh: parsed.refresh, Scheme: "Bearer", Scope: cfg.Scope,
		Limits: []waf.Limit{
			{Code: "CONSUMER_BEHAVIOUR_UNKNOWN", Detail: "How and when the consuming device applies the list is unknown; only the authenticated download record is seen."},
		},
	}, deps)
}
