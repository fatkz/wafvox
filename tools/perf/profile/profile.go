package profile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	ShortRateLimit     = 250
	ShortDurationLimit = 30
	shortDurationFloor = 15
	stepSlackSeconds   = 2
)

var (
	idForm   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	tiers    = []string{TierShort, TierLong}
	paths    = []string{PathReference, PathInline, PathAdapter, PathFull}
	entries  = []string{"nginx", "apache", "adapter", "origin"}
	services = []string{"nginx", "apache", "adapter", "shop", "agent"}
	urlNames = []string{"NGINX_URL", "APACHE_URL", "ADAPTER_URL", "SHOP_URL", "GATEWAY_URL"}
	names    = []string{"host", "shop"}
	needs    = []string{NeedRates, NeedLatency, NeedOrigin, NeedOverhead, NeedAgentCPU, NeedAgentMem, NeedGenerator, NeedTelemetry}
)

func (p Profile) Needs(name string) bool {
	return slices.Contains(p.Requires, name)
}

func (p Profile) HighVolume() bool {
	if p.Tier == TierLong || p.DurationSeconds > ShortDurationLimit {
		return true
	}
	for _, rate := range p.Rates {
		if rate > ShortRateLimit {
			return true
		}
	}
	return false
}

func (p Profile) Digest() string {
	core := p
	core.Title, core.Section, core.Stack = "", "", Stack{}
	data, err := json.Marshal(core)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (p Profile) Validate() error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("profile %q: "+format, append([]any{p.ID}, args...)...)
	}
	switch {
	case !idForm.MatchString(p.ID):
		return fail("the id must be lower case words joined by hyphens")
	case p.Title == "" || p.Section == "":
		return fail("title and section are required")
	case !slices.Contains(tiers, p.Tier):
		return fail("unknown tier %q", p.Tier)
	case !slices.Contains(paths, p.Path):
		return fail("unknown path %q", p.Path)
	case !slices.Contains(entries, p.Entry):
		return fail("unknown entry %q", p.Entry)
	case !slices.Contains(services, p.Target.Service):
		return fail("target service %q is not a name of the demo network", p.Target.Service)
	case !slices.Contains(urlNames, p.Target.URLEnv):
		return fail("target address must come from one of %s", strings.Join(urlNames, ", "))
	case !slices.Contains(names, p.Target.ServerName):
		return fail("server name must be one of %s", strings.Join(names, ", "))
	case len(p.Rates) == 0:
		return fail("at least one arrival rate is required")
	case p.WarmupSeconds <= 0:
		return fail("a warm-up is required")
	case p.MaxInFlight <= 0 || p.DeadlineMS <= 0 || p.Sessions < 0:
		return fail("concurrency limit and deadline must be positive")
	case len(p.Requires) == 0:
		return fail("required measurements are missing")
	case p.Stack.Basis == "":
		return fail("the stack basis is missing")
	case !p.Stack.Runnable && p.Stack.Needs == "":
		return fail("a profile that cannot run must say what it needs")
	}
	for _, rate := range p.Rates {
		if rate <= 0 {
			return fail("arrival rate %d is not positive", rate)
		}
		if p.Tier == TierShort && rate > ShortRateLimit {
			return fail("arrival rate %d is above the short limit of %d per second", rate, ShortRateLimit)
		}
		if p.Tier == TierLong && rate <= ShortRateLimit {
			return fail("arrival rate %d belongs to the short tier", rate)
		}
	}
	if p.Tier == TierShort && (p.DurationSeconds < shortDurationFloor || p.DurationSeconds > ShortDurationLimit || p.Repetitions < 3) {
		return fail("a short profile runs 15 to 30 seconds with at least three repetitions")
	}
	if p.Tier == TierLong && (p.DurationSeconds < 60 || p.Repetitions < 1) {
		return fail("a long profile runs at least 60 seconds")
	}
	for _, need := range p.Requires {
		if !slices.Contains(needs, need) {
			return fail("unknown required measurement %q", need)
		}
	}
	if _, err := p.Workload.Source(); err != nil {
		return fail("%v", err)
	}
	return nil
}

func LoadDir(dir string) ([]Profile, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no profile files in " + dir)
	}
	sort.Strings(files)
	out := make([]Profile, 0, len(files))
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		var p Profile
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&p); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(file), err)
		}
		if p.ID+".json" != filepath.Base(file) {
			return nil, fmt.Errorf("%s: the file must be named after the profile id %q", filepath.Base(file), p.ID)
		}
		if err := p.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(file), err)
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func Plan(profiles []Profile, sel Selection) ([]Planned, error) {
	known := map[string]bool{}
	for _, p := range profiles {
		known[p.ID] = true
	}
	for _, id := range sel.Only {
		if !known[id] {
			return nil, fmt.Errorf("unknown profile %q", id)
		}
	}
	out := make([]Planned, 0, len(profiles))
	for _, p := range profiles {
		item := Planned{Profile: p, State: StateNotRun}
		switch {
		case len(sel.Only) > 0 && !slices.Contains(sel.Only, p.ID):
			item.Reason = "not selected for this run"
		case p.HighVolume() && !sel.AllowHighVolume:
			item.Reason = "high volume profile, outside the short suite: " + p.Stack.Basis + "; needs " + p.Stack.Needs
			if p.Stack.Runnable {
				item.Reason = "high volume profile: it starts only with the explicit switch -allow-high-volume in an isolated environment"
			}
		case !p.Stack.Runnable:
			item.Reason = "cannot run in this stack: " + p.Stack.Basis + "; needs " + p.Stack.Needs
		default:
			item.State = StateRun
			item.Steps = len(p.Rates) * p.Repetitions
			item.Seconds = float64(item.Steps) * (p.DurationSeconds + p.WarmupSeconds + stepSlackSeconds)
		}
		out = append(out, item)
	}
	return out, nil
}
