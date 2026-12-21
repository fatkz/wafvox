package stack

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"wafcore/cmd/loadgen/gen"
	"wafcore/tests/kit"
	"wafcore/tools/perf/profile"
	"wafcore/tools/perf/quality"
	"wafcore/tools/perf/result"
	"wafcore/tools/perf/runner"
)

const (
	profilesDir   = "../../../tools/perf/profiles"
	templatesPath = "../../../benchmarks/quality/templates.json"
	manifestPath  = "../../../benchmarks/quality/manifest.json"
)

var (
	once    sync.Once
	bundle  result.Bundle
	quick   []profile.Profile
	runErr  error
	results = map[string]result.ProfileResult{}
)

func shortened(t *testing.T) []profile.Profile {
	t.Helper()
	catalog, err := profile.LoadDir(profilesDir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range catalog {
		catalog[i].DurationSeconds, catalog[i].WarmupSeconds, catalog[i].Repetitions = 4, 1, 1
		if len(catalog[i].Rates) > 1 {
			catalog[i].Rates = catalog[i].Rates[:1]
		}
	}
	return catalog
}

func measured(t *testing.T) {
	t.Helper()
	for _, key := range []string{"SECRETS_DIR", "GATEWAY_HOST", "NGINX_URL", "APACHE_URL", "ADAPTER_URL", "SHOP_URL", "SHOP_HOOKS_URL", "AGENT_ADMIN_URLS"} {
		kit.Env(t, key)
	}
	once.Do(func() {
		quick = shortened(t)
		bundle, runErr = runner.Execute(context.Background(), runner.Config{
			Profiles: quick, Getenv: os.Getenv, Log: os.Stderr, RunID: "stage16-stack",
			Quality: runner.QualityConfig{Mode: quality.ModeStack, Split: quality.SplitTuning, Templates: templatesPath, Entry: "nginx"},
		})
		if runErr != nil {
			return
		}
		for name, content := range bundle.Files {
			if !strings.HasSuffix(name, ".json") || name == result.ManifestName || name == result.QualityName {
				continue
			}
			var res result.ProfileResult
			if runErr = json.Unmarshal([]byte(content), &res); runErr != nil {
				return
			}
			results[res.Profile.ID] = res
		}
	})
	kit.Infra(t, runErr, "short profile run")
}

func step(t *testing.T, id string) result.Step {
	t.Helper()
	measured(t)
	res, ok := results[id]
	if !ok {
		t.Fatalf("profile %s has no result file", id)
	}
	if res.State != result.StateMeasured || len(res.Rates) != 1 || len(res.Rates[0].Steps) != 1 {
		t.Fatalf("profile %s was not measured: %s %s", id, res.State, res.Reason)
	}
	return res.Rates[0].Steps[0]
}

func clean(t *testing.T, id string, s result.Step) {
	t.Helper()
	load := s.Load
	if load.Planned == 0 || load.Started != load.Planned || load.Completed != load.Planned || load.Dropped != 0 || load.Errors != 0 || load.Unfinished != 0 {
		t.Errorf("%s: schedule was not held: planned %d, started %d, completed %d, dropped %d, errors %d", id, load.Planned, load.Started, load.Completed, load.Dropped, load.Errors)
	}
	if load.UnexpectedStatus != 0 || load.WrongAllow != 0 || load.WrongRefusal != 0 {
		t.Errorf("%s: unexpected answers %d, wrong allows %d, wrong refusals %d, statuses %v", id, load.UnexpectedStatus, load.WrongAllow, load.WrongRefusal, load.StatusCounts)
	}
	if load.Saturated || load.Aborted {
		t.Errorf("%s: generator saturated %v, aborted %v", id, load.SaturationReasons, load.AbortReason)
	}
	if s.Origin == nil || s.Origin.RefusalsReachingOrigin != 0 || s.Origin.Delta != s.Origin.NormalSent {
		t.Errorf("%s: origin accounting %+v", id, s.Origin)
	}
	if !strings.HasPrefix(load.TLS, "TLS 1.3") {
		t.Errorf("%s: negotiated %q", id, load.TLS)
	}
	env := s.Environment
	if env.CPUModel == "" || env.Cores < 1 || env.MemoryBytes == 0 || env.Network == "" || env.Data == "" || env.Timestamp == "" || env.SourceVersion == "" {
		t.Errorf("%s: environment is incomplete: %+v", id, env)
	}
}

func throughAgents(t *testing.T, id string, s result.Step) {
	t.Helper()
	if s.Agents == nil {
		t.Fatalf("%s: agent metrics are missing: %s", id, s.AgentsNote)
	}
	sent := float64(s.Load.Started + s.Load.WarmupStarted)
	if s.Agents.Count != 2 || s.Agents.RequestsTotal != sent || s.Agents.TelemetryGap != 0 {
		t.Errorf("%s: the agents counted %.0f requests, the generator sent %.0f (agents %d)", id, s.Agents.RequestsTotal, sent, s.Agents.Count)
	}
	overhead := s.Agents.Merged["overhead"]
	if float64(overhead.Count) != sent || overhead.P50MS <= 0 || overhead.P99MS < overhead.P50MS {
		t.Errorf("%s: merged overhead histogram %+v for %.0f requests", id, overhead, sent)
	}
	if s.Agents.Blocked != float64(s.Load.ExpectedRefusals)+float64(s.Load.WarmupStarted-s.Load.WarmupNormalStarted) {
		t.Errorf("%s: the agents blocked %.0f requests, the generator sent %d labelled refusals in the window", id, s.Agents.Blocked, s.Load.ExpectedRefusals)
	}
	if s.Environment.RuleVersion == "" || s.Environment.AgentCount != 2 {
		t.Errorf("%s: rule version %q, agents %d", id, s.Environment.RuleVersion, s.Environment.AgentCount)
	}
}

func TestSearchRunsThroughBothEntries(t *testing.T) {
	for _, id := range []string{"search-nginx-inline", "search-apache-inline"} {
		s := step(t, id)
		clean(t, id, s)
		throughAgents(t, id, s)
		if s.Load.SessionsOpened == 0 || s.Load.RequestsWithSession == 0 {
			t.Errorf("%s: no visitor session was opened: %d sessions, %d requests with a session", id, s.Load.SessionsOpened, s.Load.RequestsWithSession)
		}
		if s.Load.UniqueRequests < s.Load.Started*9/10 || s.Load.RequestBytes.Max > 1024 {
			t.Errorf("%s: variety %d of %d, largest request %d bytes", id, s.Load.UniqueRequests, s.Load.Started, s.Load.RequestBytes.Max)
		}
	}
}

func TestRefusalMixesNeverReachTheOrigin(t *testing.T) {
	for id, kind := range map[string]string{
		"search-nginx-inline-validation": gen.KindValidation, "search-apache-inline-validation": gen.KindValidation,
		"search-nginx-inline-security": gen.KindSecurity, "search-apache-inline-security": gen.KindSecurity,
		"json-nginx-inline-validation": gen.KindValidation, "json-apache-inline-validation": gen.KindValidation,
	} {
		s := step(t, id)
		clean(t, id, s)
		throughAgents(t, id, s)
		if s.Load.ExpectedRefusals == 0 || s.Load.Kinds[kind].Expected != s.Load.ExpectedRefusals || s.Load.Kinds[kind].Started != s.Load.Kinds[kind].Expected {
			t.Errorf("%s: labelled refusals %+v, expected refusals %d", id, s.Load.Kinds, s.Load.ExpectedRefusals)
		}
	}
	oversize := step(t, "json-nginx-inline-validation")
	if oversize.Load.StatusCounts["413"] == 0 || oversize.Load.RequestBytes.Max <= 4096 {
		t.Errorf("no body above the policy ceiling was refused: statuses %v, largest request %d bytes", oversize.Load.StatusCounts, oversize.Load.RequestBytes.Max)
	}
}

func TestClassesAreMeasuredSeparately(t *testing.T) {
	for _, id := range []string{"json-nginx-inline", "json-apache-inline", "response-nginx-inline", "response-apache-inline", "upload-nginx-inline", "upload-apache-inline", "full-nginx", "full-apache"} {
		s := step(t, id)
		clean(t, id, s)
		throughAgents(t, id, s)
	}
	if s := step(t, "json-nginx-inline"); s.Load.RequestBytes.Min < 1024 || s.Load.RequestBytes.Max > 4200 || s.Load.Methods["POST"] != s.Load.Started {
		t.Errorf("order bodies span %d to %d bytes, methods %v", s.Load.RequestBytes.Min, s.Load.RequestBytes.Max, s.Load.Methods)
	}
	if s := step(t, "full-nginx"); s.Load.Methods["GET"] == 0 || s.Load.Methods["POST"] == 0 || s.Load.Kinds[gen.KindSecurity].Expected == 0 || s.Load.Kinds[gen.KindValidation].Expected == 0 {
		t.Errorf("the full profile is not a read and write mix with refusals: methods %v, kinds %+v", s.Load.Methods, s.Load.Kinds)
	}
}

func TestReferenceAndAdapterPaths(t *testing.T) {
	for _, id := range []string{"search-origin-direct", "json-origin-direct"} {
		s := step(t, id)
		clean(t, id, s)
		if s.Agents != nil || s.AgentsNote == "" || s.Environment.AgentCount != 0 {
			t.Errorf("%s: the reference path reports agent figures: %+v", id, s.Agents)
		}
	}
	for _, id := range []string{"search-adapter-direct", "search-adapter-direct-refusals"} {
		s := step(t, id)
		clean(t, id, s)
		if s.Agents != nil || s.AgentsNote == "" {
			t.Errorf("%s: the adapter path reports in-agent gateway figures: %+v", id, s.Agents)
		}
	}
	if s := step(t, "search-adapter-direct-refusals"); s.Load.ExpectedRefusals == 0 {
		t.Errorf("the adapter refused nothing: %v", s.Load.StatusCounts)
	}
}

func TestProfilesThatCannotRunProduceNoNumber(t *testing.T) {
	measured(t)
	var manifest result.Manifest
	if err := json.Unmarshal([]byte(bundle.Files[result.ManifestName]), &manifest); err != nil {
		t.Fatal(err)
	}
	listed := map[string]result.Entry{}
	for _, entry := range manifest.Profiles {
		listed[entry.ID] = entry
	}
	for _, p := range quick {
		entry, ok := listed[p.ID]
		if !ok {
			t.Errorf("%s is missing from the manifest", p.ID)
			continue
		}
		if p.Stack.Runnable && p.Tier == profile.TierShort {
			continue
		}
		if entry.State != result.StateNotRun || entry.Reason == "" || entry.File != "" {
			t.Errorf("%s cannot run in the stack and has the entry %+v", p.ID, entry)
		}
		if _, ok := bundle.Files[p.ID+".json"]; ok {
			t.Errorf("%s cannot run in the stack and has a result file", p.ID)
		}
	}
}

func TestReaderAcceptsTheRealResultDirectory(t *testing.T) {
	measured(t)
	dir, err := bundle.Write(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	report, err := result.Check(dir, result.Options{Catalog: quick, QualityManifest: manifestPath})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range report.Profiles {
		if v.Status == result.Fail {
			t.Errorf("%s failed: %v", v.ID, v.Messages)
		}
		for _, message := range v.Messages {
			known := strings.Contains(message, "repetition at") || strings.Contains(message, "agent_cpu") || strings.Contains(message, "agent_memory") || strings.Contains(message, "cannot run in this stack") || strings.Contains(message, "long profile without an explicit result file")
			if !known {
				t.Errorf("%s: unexpected message %q", v.ID, message)
			}
		}
	}
	if report.Quality.Status != result.Fail || !strings.Contains(strings.Join(report.Quality.Messages, "\n"), "tuning") {
		t.Errorf("the tuning split must never pass as the final check: %s %v", report.Quality.Status, report.Quality.Messages)
	}
	if report.Capacity != result.NotRun || report.ExitCode == 0 || !strings.Contains(report.Statement, "target capacity not verified") {
		t.Errorf("capacity %s, exit code %d, statement %q", report.Capacity, report.ExitCode, report.Statement)
	}
	summary, err := result.Summary(dir, result.Options{Catalog: quick, QualityManifest: manifestPath})
	if err != nil || !strings.Contains(summary, "search-nginx-inline") || !strings.Contains(summary, "in-agent overhead") {
		t.Errorf("summary: %v\n%s", err, summary)
	}
}

func TestLabelledSetGivesTheSameDecisionsThroughTheEntryAndTheEngine(t *testing.T) {
	measured(t)
	content, ok := bundle.Files[result.QualityName]
	if !ok {
		t.Fatal("the run produced no quality result")
	}
	var through quality.Report
	if err := json.Unmarshal([]byte(content), &through); err != nil {
		t.Fatal(err)
	}
	if through.Mode != quality.ModeStack || through.Split != quality.SplitTuning || through.Entry != "nginx" {
		t.Fatalf("quality header: %s %s %s", through.Mode, through.Split, through.Entry)
	}
	if through.Legitimate.Errors != 0 || through.Violations.Errors != 0 || through.Violations.Missed != 0 {
		t.Errorf("through the entry: %d samples without an answer, %d violations missed", through.Legitimate.Errors+through.Violations.Errors, through.Violations.Missed)
	}
	if through.RefusalsReachingOrigin.State != result.StateMeasured || through.RefusalsReachingOrigin.Value != 0 {
		t.Errorf("labelled violations at the origin: %+v", through.RefusalsReachingOrigin)
	}
	templates, err := quality.Load(templatesPath)
	if err != nil {
		t.Fatal(err)
	}
	samples, err := templates.Generate(quality.SplitTuning)
	if err != nil {
		t.Fatal(err)
	}
	decide, _, done, err := quality.EngineDecider()
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	inside, err := quality.Evaluate(samples, decide, 4)
	if err != nil {
		t.Fatal(err)
	}
	if inside.Digest != through.Digest {
		t.Fatalf("the two runs used different sets: %s and %s", inside.Digest, through.Digest)
	}
	byClass := map[string]quality.ClassStats{}
	for _, c := range inside.Classes {
		byClass[c.Label+" "+c.Class] = c
	}
	for _, c := range through.Classes {
		want := byClass[c.Label+" "+c.Class]
		if c.Total != want.Total || c.Refused != want.Refused || c.Allowed != want.Allowed {
			t.Errorf("class %s %s: through the entry %d allowed and %d refused, in the engine %d allowed and %d refused", c.Label, c.Class, c.Allowed, c.Refused, want.Allowed, want.Refused)
		}
	}
}

func TestRunnerRefusesTargetsOutsideTheDemoNetworkInsideTheStack(t *testing.T) {
	control := kit.Env(t, "CONTROL_URL")
	getenv := func(key string) string {
		if key == "NGINX_URL" {
			return control
		}
		return os.Getenv(key)
	}
	_, err := runner.Execute(context.Background(), runner.Config{Profiles: shortened(t), Getenv: getenv, RunID: "refused", Quality: runner.QualityConfig{Mode: runner.QualityOff}})
	if err == nil || !strings.Contains(err.Error(), "not a service of the isolated demo network") {
		t.Fatalf("a run against the control plane was not refused: %v", err)
	}
	heavy := shortened(t)
	for i := range heavy {
		if heavy[i].ID == "search-nginx-inline" {
			heavy[i].Rates = []int{2000}
		}
	}
	_, err = runner.Execute(context.Background(), runner.Config{Profiles: heavy, Selection: profile.Selection{Only: []string{"search-nginx-inline"}, AllowHighVolume: true}, Getenv: os.Getenv, RunID: "refused", Quality: runner.QualityConfig{Mode: runner.QualityOff}})
	if err == nil || !strings.Contains(err.Error(), "high volume") {
		t.Fatalf("a high volume profile started although no worker state was given: %v", err)
	}
}
