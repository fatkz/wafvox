package panos

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed/pull"
)

const Provider = "panos"

var (
	listName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	intervals = []time.Duration{5 * time.Minute, time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour}
)

func init() {
	waf.Register(Provider, New)
}

func FeedID(edlName string) (string, error) {
	if !listName.MatchString(edlName) {
		return "", errors.New("edl_name must start with a letter or digit and consist of at most 32 letters, digits, hyphens and underscores")
	}
	sum := sha256.Sum256([]byte(edlName))
	return "edl-" + strings.ToLower(edlName) + "-" + hex.EncodeToString(sum[:4]), nil
}

type settings struct {
	listName   string
	feedID     string
	devicesRef string
	ruleRef    string
	refresh    time.Duration
}

func parse(cfg waf.Config) (settings, error) {
	if err := pull.Exact(cfg, Provider, "device_ref", "edl_name", "rule_ref", "refresh_seconds"); err != nil {
		return settings{}, err
	}
	out := settings{listName: cfg.Settings["edl_name"], devicesRef: cfg.Settings["device_ref"], ruleRef: cfg.Settings["rule_ref"]}
	feedID, err := FeedID(out.listName)
	if err != nil {
		return settings{}, err
	}
	refresh, ok := pull.Seconds(cfg.Settings["refresh_seconds"], 300, 2592000, 1)
	if !ok || !slices.Contains(intervals, refresh) {
		return settings{}, errors.New("refresh_seconds can only be 300, 3600, 86400, 604800 or 2592000")
	}
	out.feedID, out.refresh = feedID, refresh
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
		Provider: Provider, Account: Provider + ":" + parsed.listName, FeedID: parsed.feedID, DevicesRef: parsed.devicesRef, BindingRef: parsed.ruleRef,
		Refresh: parsed.refresh, Scheme: "Basic", Scope: cfg.Scope,
		Limits: []waf.Limit{
			{Code: "POLICY_REQUIRED", Detail: "An external dynamic list is not enforced and does not count toward capacity unless it is used as a source or destination address in a security rule."},
			{Code: "EDL_CAPACITY_SHARED", Detail: "The shared IP capacity for all external dynamic lists on the firewall depends on the model and version (PA-400, PA-1400 and VM-Series: 50 000); lines over the limit are skipped."},
			{Code: "EDL_HTTPS_REQUIRED", Detail: "PAN-OS sends the client credentials (username and password) only to an HTTPS source; the publishing address must be served over TLS and a certificate profile must be defined on the device."},
			{Code: "EDL_AUTH_FAILURE_STOPS_ENFORCEMENT", Detail: "If server or client authentication fails the firewall stops enforcing the last list it downloaded; credential changes must be coordinated with the device."},
			{Code: "REFRESH_GRANULARITY", Detail: "The list check interval can only be five minutes, hourly, daily, weekly or monthly; the monthly option is written as 2592000 seconds."},
		},
	}, deps)
}
