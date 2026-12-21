package stage16

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wafcore/cmd/loadgen/gen"
	"wafcore/tools/perf/profile"
)

const profilesDir = "../../tools/perf/profiles"

func catalog(t testing.TB) []profile.Profile {
	t.Helper()
	out, err := profile.LoadDir(profilesDir)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func byID(t testing.TB, id string) profile.Profile {
	t.Helper()
	for _, p := range catalog(t) {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("profile %s is missing", id)
	return profile.Profile{}
}

func valid() profile.Profile {
	return profile.Profile{
		ID: "search-nginx-inline", Title: "Search through NGINX and the agent pool", Section: "14.1 item 1", Tier: profile.TierShort, Path: profile.PathInline, Entry: "nginx",
		Target:   profile.Target{Service: "nginx", URLEnv: "NGINX_URL", ServerName: "host", HostHeader: true},
		Workload: gen.Workload{Class: "search", Mix: map[string]float64{"normal": 1}, Seed: 1},
		Rates:    []int{50, 250}, DurationSeconds: 15, WarmupSeconds: 3, Repetitions: 3, MaxInFlight: 256, DeadlineMS: 1000, Sessions: 100,
		Requires: []string{profile.NeedRates, profile.NeedLatency, profile.NeedOrigin, profile.NeedOverhead},
		Stack:    profile.Stack{Runnable: true, Basis: "NGINX routes the demo host to the agent pool"},
	}
}

func TestEveryProfileFileIsValid(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(profilesDir, "*.json"))
	if err != nil || len(files) < 20 {
		t.Fatalf("%d profile files: %v", len(files), err)
	}
	profiles := catalog(t)
	if len(profiles) != len(files) {
		t.Fatalf("%d files, %d profiles: one file must hold one profile", len(files), len(profiles))
	}
	seen := map[string]bool{}
	for i, p := range profiles {
		if err := p.Validate(); err != nil {
			t.Errorf("%s: %v", p.ID, err)
		}
		if seen[p.ID] {
			t.Errorf("profile id %s is used twice", p.ID)
		}
		seen[p.ID] = true
		if i > 0 && profiles[i-1].ID > p.ID {
			t.Errorf("profiles are not ordered by id at %s", p.ID)
		}
		if _, err := os.Stat(filepath.Join(profilesDir, p.ID+".json")); err != nil {
			t.Errorf("profile %s is not stored in a file of its own name", p.ID)
		}
		if p.Stack.Basis == "" {
			t.Errorf("%s does not say what in the stack makes it runnable or not", p.ID)
		}
		if !p.Stack.Runnable && p.Stack.Needs == "" {
			t.Errorf("%s cannot run and does not say what it would need", p.ID)
		}
		if len(p.Digest()) != 71 || !strings.HasPrefix(p.Digest(), "sha256:") {
			t.Errorf("%s has digest %q", p.ID, p.Digest())
		}
	}
}

func TestShortProfilesCoverSectionFourteen(t *testing.T) {
	paths := map[string]map[string][]profile.Profile{}
	classes, mixes := map[string]int{}, map[string]int{}
	for _, p := range catalog(t) {
		if p.Tier != profile.TierShort {
			continue
		}
		if paths[p.Entry] == nil {
			paths[p.Entry] = map[string][]profile.Profile{}
		}
		paths[p.Entry][p.Path] = append(paths[p.Entry][p.Path], p)
		if p.DurationSeconds < 15 || p.DurationSeconds > 30 || p.WarmupSeconds <= 0 || p.Repetitions < 3 {
			t.Errorf("%s: duration %v s, warm-up %v s, %d repetitions", p.ID, p.DurationSeconds, p.WarmupSeconds, p.Repetitions)
		}
		if p.HighVolume() {
			t.Errorf("%s is a short profile and counts as high volume", p.ID)
		}
		if !p.Stack.Runnable {
			continue
		}
		classes[p.Workload.Class]++
		for kind, share := range p.Workload.Mix {
			if share > 0 {
				mixes[p.Workload.Class+":"+kind]++
			}
		}
		for _, rate := range p.Rates {
			if rate != 50 && rate != 250 && p.Workload.Class != "upload" {
				t.Errorf("%s uses rate %d", p.ID, rate)
			}
		}
		if p.Workload.Class == "search" && len(p.Rates) != 2 {
			t.Errorf("%s must run at 50 and 250 requests per second", p.ID)
		}
		if !p.Needs(profile.NeedRates) || !p.Needs(profile.NeedLatency) || !p.Needs(profile.NeedGenerator) {
			t.Errorf("%s does not require the basic measurements", p.ID)
		}
		if p.Path != profile.PathReference && !p.Needs(profile.NeedOrigin) {
			t.Errorf("%s does not check what reaches the origin", p.ID)
		}
		if (p.Path == profile.PathInline || p.Path == profile.PathFull) && !(p.Needs(profile.NeedOverhead) && p.Needs(profile.NeedAgentCPU) && p.Needs(profile.NeedAgentMem)) {
			t.Errorf("%s runs through the agents and does not require their histograms and process figures", p.ID)
		}
		if p.Path == profile.PathFull && !p.Needs(profile.NeedTelemetry) {
			t.Errorf("%s is the telemetry profile and does not reconcile the counters", p.ID)
		}
		if p.Path == profile.PathAdapter && p.Needs(profile.NeedOverhead) {
			t.Errorf("%s requires in-agent histograms that the adapter path does not have", p.ID)
		}
	}
	for _, entry := range []string{"nginx", "apache"} {
		for _, path := range []string{profile.PathReference, profile.PathInline, profile.PathAdapter, profile.PathFull} {
			if len(paths[entry][path]) == 0 {
				t.Errorf("entry %s has no profile for path %s", entry, path)
			}
		}
		for _, p := range paths[entry][profile.PathReference] {
			if p.Stack.Runnable {
				t.Errorf("%s: the entries cannot reach the shop without the agent in the compose stack", p.ID)
			}
		}
		for _, p := range paths[entry][profile.PathAdapter] {
			if p.Stack.Runnable {
				t.Errorf("%s: the entries have no route to the adapter in the compose stack", p.ID)
			}
		}
		runnable := 0
		for _, p := range paths[entry][profile.PathInline] {
			if p.Stack.Runnable {
				runnable++
			}
		}
		if runnable < 4 {
			t.Errorf("entry %s has %d runnable agent profiles", entry, runnable)
		}
	}
	for _, class := range []string{"search", "json", "upload", "response", "mixed"} {
		if classes[class] == 0 {
			t.Errorf("no runnable short profile for class %s", class)
		}
	}
	for _, mix := range []string{"search:normal", "search:validation", "search:security", "json:normal", "json:validation"} {
		if mixes[mix] == 0 {
			t.Errorf("no runnable short profile records the mix %s", mix)
		}
	}
	if origin := byID(t, "search-origin-direct"); !origin.Stack.Runnable || origin.Path != profile.PathReference || origin.Target.Service != "shop" {
		t.Errorf("the isolated reference to the origin is not runnable: %+v", origin)
	}
	if adapter := byID(t, "search-adapter-direct"); !adapter.Stack.Runnable || adapter.Path != profile.PathAdapter || adapter.Target.Service != "adapter" {
		t.Errorf("the adapter profile is not runnable: %+v", adapter)
	}
}

func TestLongProfilesAreListedAndNeverRunnableInTheStack(t *testing.T) {
	want := map[string]int{"capacity-8450": 8450, "surge-16900": 16900, "scale-25000": 25000, "scale-50000": 50000, "scale-100000": 100000, "peak-200000": 200000}
	for id, rate := range want {
		p := byID(t, id)
		if p.Tier != profile.TierLong || len(p.Rates) != 1 || p.Rates[0] != rate || p.Stack.Runnable || !p.HighVolume() || !p.EnforceOverheadTarget {
			t.Errorf("%s: %+v", id, p)
		}
	}
	if p := byID(t, "capacity-8450"); p.DurationSeconds != 1800 || p.Repetitions < 3 || float64(p.Rates[0])*p.DurationSeconds != 15210000 {
		t.Errorf("first target: %v s, %d repetitions", p.DurationSeconds, p.Repetitions)
	}
	if p := byID(t, "surge-16900"); p.DurationSeconds != 60 {
		t.Errorf("surge lasts %v s", p.DurationSeconds)
	}
	if p := byID(t, "peak-200000"); p.DurationSeconds < 900 {
		t.Errorf("peak lasts %v s", p.DurationSeconds)
	}
	if p := byID(t, "soak"); p.Tier != profile.TierLong || p.DurationSeconds != 7200 || p.Stack.Runnable {
		t.Errorf("soak: %+v", p)
	}
}

func TestInvalidProfilesAreRejected(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatalf("the reference profile is invalid: %v", err)
	}
	for name, change := range map[string]func(*profile.Profile){
		"no id":             func(p *profile.Profile) { p.ID = "" },
		"id form":           func(p *profile.Profile) { p.ID = "Search Profile" },
		"tier":              func(p *profile.Profile) { p.Tier = "medium" },
		"path":              func(p *profile.Profile) { p.Path = "bypass" },
		"entry":             func(p *profile.Profile) { p.Entry = "iis" },
		"service":           func(p *profile.Profile) { p.Target.Service = "example.com" },
		"url variable":      func(p *profile.Profile) { p.Target.URLEnv = "https://nginx:8443" },
		"no rate":           func(p *profile.Profile) { p.Rates = nil },
		"zero rate":         func(p *profile.Profile) { p.Rates = []int{0} },
		"high rate short":   func(p *profile.Profile) { p.Rates = []int{50, 1000} },
		"short duration":    func(p *profile.Profile) { p.DurationSeconds = 5 },
		"long duration":     func(p *profile.Profile) { p.DurationSeconds = 120 },
		"no warm-up":        func(p *profile.Profile) { p.WarmupSeconds = 0 },
		"two repetitions":   func(p *profile.Profile) { p.Repetitions = 2 },
		"no concurrency":    func(p *profile.Profile) { p.MaxInFlight = 0 },
		"no deadline":       func(p *profile.Profile) { p.DeadlineMS = 0 },
		"unknown need":      func(p *profile.Profile) { p.Requires = append(p.Requires, "vibes") },
		"no needs":          func(p *profile.Profile) { p.Requires = nil },
		"no basis":          func(p *profile.Profile) { p.Stack.Basis = "" },
		"not runnable bare": func(p *profile.Profile) { p.Stack = profile.Stack{Basis: "no route"} },
		"workload":          func(p *profile.Profile) { p.Workload.Class = "download" },
		"no title":          func(p *profile.Profile) { p.Title = "" },
	} {
		p := valid()
		change(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: an invalid profile was accepted", name)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "broken.json"), []byte(`{"id":"broken","surprise":true}`), 0o644)
	if _, err := profile.LoadDir(dir); err == nil {
		t.Error("a profile file with an unknown field was accepted")
	}
	renamed := valid()
	data, _ := json.Marshal(renamed)
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, "another-name.json"), data, 0o644)
	if _, err := profile.LoadDir(other); err == nil {
		t.Error("a profile stored under another file name was accepted")
	}
	if _, err := profile.LoadDir(t.TempDir()); err == nil {
		t.Error("an empty profile directory was accepted")
	}
}

func TestPlanListsEveryProfileAndRunsOnlyWhatTheStackAllows(t *testing.T) {
	plan, err := profile.Plan(catalog(t), profile.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != len(catalog(t)) {
		t.Fatalf("the plan lists %d of %d profiles", len(plan), len(catalog(t)))
	}
	steps := 0
	for _, item := range plan {
		p := item.Profile
		switch {
		case p.Tier == profile.TierLong:
			if item.State != profile.StateNotRun || item.Steps != 0 || item.Reason == "" {
				t.Errorf("%s: a long profile is part of the default plan: %+v", p.ID, item)
			}
		case !p.Stack.Runnable:
			if item.State != profile.StateNotRun || item.Steps != 0 || !strings.Contains(item.Reason, p.Stack.Basis) {
				t.Errorf("%s: a profile that cannot run was planned: %+v", p.ID, item)
			}
		default:
			if item.State != profile.StateRun || item.Steps != len(p.Rates)*p.Repetitions || item.Seconds < float64(item.Steps)*(p.DurationSeconds+p.WarmupSeconds) {
				t.Errorf("%s: %+v", p.ID, item)
			}
			steps += item.Steps
		}
	}
	if steps < 60 {
		t.Fatalf("the default plan holds %d steps", steps)
	}
	only, err := profile.Plan(catalog(t), profile.Selection{Only: []string{"search-nginx-inline"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range only {
		if (item.Profile.ID == "search-nginx-inline") != (item.State == profile.StateRun) {
			t.Errorf("selection: %s is %s", item.Profile.ID, item.State)
		}
		if item.Profile.ID != "search-nginx-inline" && item.Profile.Tier == profile.TierShort && item.Profile.Stack.Runnable && !strings.Contains(item.Reason, "not selected") {
			t.Errorf("%s: reason %q", item.Profile.ID, item.Reason)
		}
	}
	if _, err := profile.Plan(catalog(t), profile.Selection{Only: []string{"no-such-profile"}}); err == nil {
		t.Error("an unknown profile was selected")
	}
	long, err := profile.Plan(catalog(t), profile.Selection{Only: []string{"capacity-8450"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range long {
		if item.Profile.ID == "capacity-8450" && (item.State != profile.StateNotRun || !strings.Contains(item.Reason, "high volume")) {
			t.Errorf("a long profile was planned without the explicit permission: %+v", item)
		}
	}
	allowed, err := profile.Plan(catalog(t), profile.Selection{Only: []string{"capacity-8450", "scale-25000"}, AllowHighVolume: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range allowed {
		if item.Profile.Tier == profile.TierLong && item.State != profile.StateNotRun {
			t.Errorf("%s cannot run in the compose stack and was planned: %+v", item.Profile.ID, item)
		}
	}
}
