package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wafcore/tools/perf/quality"
	"wafcore/tools/perf/result"
)

var paths = []string{"-profiles", "profiles", "-templates", "../../benchmarks/quality/templates.json", "-quality-manifest", "../../benchmarks/quality/manifest.json"}

func call(t *testing.T, env map[string]string, input string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(input), &stdout, &stderr, func(key string) string { return env[key] })
	return code, stdout.String(), stderr.String()
}

func with(command string, extra ...string) []string {
	return append(append([]string{command}, paths...), extra...)
}

func TestPlanValidatesAndListsEveryProfile(t *testing.T) {
	code, out, errs := call(t, nil, "", with("plan")...)
	if code != 0 {
		t.Fatalf("exit code %d: %s", code, errs)
	}
	files, _ := filepath.Glob("profiles/*.json")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != len(files)+3 {
		t.Fatalf("%d lines for %d profiles:\n%s", len(lines), len(files), out)
	}
	for _, want := range []string{"NOT_RUN   capacity-8450", "NOT_RUN   search-nginx-shop", "NOT_RUN   search-apache-adapter", "RUN       search-nginx-inline ", "RUN       full-apache", "114 steps", "check split 34400 samples"} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan misses %q:\n%s", want, out)
		}
	}
	dry, same, _ := call(t, nil, "", with("run", "-dry-run")...)
	if dry != 0 || same != out {
		t.Fatalf("the dry run of the runner differs from the plan (exit code %d)", dry)
	}
	code, out, _ = call(t, nil, "", with("plan", "-only", "search-nginx-inline,capacity-8450")...)
	if code != 0 || !strings.Contains(out, "plan: 33 profiles, 6 steps") || !strings.Contains(out, "NOT_RUN   capacity-8450") {
		t.Fatalf("selection (exit code %d):\n%s", code, out)
	}
	if code, _, errs := call(t, nil, "", with("plan", "-only", "no-such-profile")...); code != exitUsage || !strings.Contains(errs, "no-such-profile") {
		t.Fatalf("unknown profile: exit code %d, %s", code, errs)
	}
}

func TestPlanRejectsBrokenInputs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "broken.json"), []byte(`{"id":"broken","tier":"short"}`), 0o644)
	code, out, errs := call(t, nil, "", "plan", "-profiles", dir, "-templates", paths[3], "-quality-manifest", paths[5])
	if code != exitUsage || out != "" || !strings.Contains(errs, "invalid profile") || !strings.Contains(errs, "broken") {
		t.Fatalf("broken profile: exit code %d, %q, %q", code, out, errs)
	}
	manifest, err := quality.LoadManifest(paths[5])
	if err != nil {
		t.Fatal(err)
	}
	manifest.Digests[quality.SplitCheck] = "sha256:edited"
	data, _ := json.Marshal(manifest)
	edited := filepath.Join(dir, "manifest.json")
	os.WriteFile(edited, data, 0o644)
	code, out, errs = call(t, nil, "", "plan", "-profiles", "profiles", "-templates", paths[3], "-quality-manifest", edited)
	if code != exitUsage || out != "" || !strings.Contains(errs, "invalid labelled set") || !strings.Contains(errs, "check split") {
		t.Fatalf("edited manifest: exit code %d, %q, %q", code, out, errs)
	}
	if code, _, _ := call(t, nil, ""); code != exitUsage {
		t.Fatalf("no command: exit code %d", code)
	}
	if code, _, _ := call(t, nil, "", "benchmark"); code != exitUsage {
		t.Fatalf("unknown command: exit code %d", code)
	}
}

func TestRunRefusesTargetsOutsideTheDemoNetwork(t *testing.T) {
	base := map[string]string{
		"SECRETS_DIR": t.TempDir(), "GATEWAY_HOST": "shop.example.com", "AGENT_ADMIN_URLS": "https://agent:9444,https://agent2:9444", "SHOP_HOOKS_URL": "https://shop:9443",
		"NGINX_URL": "https://nginx:8443", "APACHE_URL": "https://apache:8443", "ADAPTER_URL": "https://adapter:8443", "SHOP_URL": "https://shop:8443",
	}
	for key, foreign := range map[string]string{
		"AGENT_ADMIN_URLS": "https://agent:9444,https://metrics.example.org:9444", "SHOP_HOOKS_URL": "https://198.51.100.7:9443", "NGINX_URL": "https://www.example.com",
		"APACHE_URL": "http://apache:8443", "ADAPTER_URL": "https://adapter:8443/search?q=x", "SHOP_URL": "https://shop.example.com:8443",
	} {
		env := map[string]string{}
		for name, value := range base {
			env[name] = value
		}
		env[key] = foreign
		code, out, errs := call(t, env, "", with("run", "-quality", "off")...)
		if code != exitUsage || out != "" || !strings.Contains(errs, "the run was refused") {
			t.Errorf("%s=%s: exit code %d, output %q, %q", key, foreign, code, out, errs)
		}
	}
	code, out, errs := call(t, map[string]string{}, "", with("run", "-quality", "off")...)
	if code != exitUsage || out != "" || !strings.Contains(errs, "SECRETS_DIR") {
		t.Fatalf("no environment: exit code %d, %q, %q", code, out, errs)
	}
	if code, _, errs := call(t, base, "", with("run", "-quality", "sometimes")...); code != exitUsage || !strings.Contains(errs, "unknown quality mode") {
		t.Fatalf("unknown quality mode: exit code %d, %q", code, errs)
	}
}

func TestCheckExitCodeFollowsTheShortSuite(t *testing.T) {
	code, out, _ := call(t, nil, "", with("check", t.TempDir())...)
	if code != exitFailed || !strings.Contains(out, "short suite: NOT_RUN") || !strings.Contains(out, "capacity: NOT_RUN") || !strings.Contains(out, "target capacity not verified") || !strings.Contains(out, "NOT_RUN  capacity-8450") {
		t.Fatalf("empty directory: exit code %d\n%s", code, out)
	}
	if code, _, errs := call(t, nil, "", with("check", filepath.Join(t.TempDir(), "absent"))...); code != exitUsage || !strings.Contains(errs, "not a readable directory") {
		t.Fatalf("absent directory: exit code %d, %q", code, errs)
	}
	if code, _, _ := call(t, nil, "", with("check")...); code != exitUsage {
		t.Fatalf("no directory: exit code %d", code)
	}
	code, out, _ = call(t, nil, "", with("render", t.TempDir())...)
	if code != 0 || !strings.Contains(out, "| capacity-8450 | long | NOT_RUN |") || !strings.Contains(out, "target capacity not verified") {
		t.Fatalf("summary of an empty directory: exit code %d\n%s", code, out)
	}
}

func TestUnpackWritesOnlyPlainFileNames(t *testing.T) {
	root := t.TempDir()
	bundle, _ := json.Marshal(result.Bundle{Directory: "short-test", Files: map[string]string{"manifest.json": "{}\n", "summary.md": "# run\n"}})
	code, out, errs := call(t, nil, string(bundle), "unpack", root)
	if code != 0 || strings.TrimSpace(out) != filepath.Join(root, "short-test") {
		t.Fatalf("exit code %d, %q, %q", code, out, errs)
	}
	if data, err := os.ReadFile(filepath.Join(root, "short-test", "summary.md")); err != nil || string(data) != "# run\n" {
		t.Fatalf("unpacked file: %q %v", data, err)
	}
	for _, bad := range []result.Bundle{
		{Directory: "../outside", Files: map[string]string{"a.json": "{}"}},
		{Directory: "short-test", Files: map[string]string{"../a.json": "{}"}},
		{Directory: "short-test", Files: map[string]string{".hidden": "{}"}},
		{Directory: "", Files: map[string]string{"a.json": "{}"}},
	} {
		data, _ := json.Marshal(bad)
		if code, _, _ := call(t, nil, string(data), "unpack", root); code == 0 {
			t.Errorf("bundle %+v was written", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(root), "outside")); err == nil {
		t.Fatal("a file was written outside the target directory")
	}
	if code, _, _ := call(t, nil, "not json", "unpack", root); code != exitUsage {
		t.Fatalf("broken bundle: exit code %d", code)
	}
}

func TestManifestCommandMatchesTheRecordedDigests(t *testing.T) {
	code, out, errs := call(t, nil, "", "manifest", "-templates", paths[3])
	if code != 0 {
		t.Fatalf("exit code %d: %s", code, errs)
	}
	var current quality.Manifest
	if err := json.Unmarshal([]byte(out), &current); err != nil {
		t.Fatal(err)
	}
	recorded, err := quality.LoadManifest(paths[5])
	if err != nil {
		t.Fatal(err)
	}
	if current.Seed != recorded.Seed || current.Digests[quality.SplitCheck] != recorded.Digests[quality.SplitCheck] || current.Digests[quality.SplitTuning] != recorded.Digests[quality.SplitTuning] {
		t.Fatalf("recorded %+v, generated %+v", recorded, current)
	}
}

func TestQualityCommandEvaluatesTheTuningSplitByDefault(t *testing.T) {
	code, out, errs := call(t, nil, "", "quality", "-templates", paths[3])
	if code != 0 {
		t.Fatalf("exit code %d: %s", code, errs)
	}
	var report quality.Report
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	loaded, err := quality.Load(paths[3])
	if err != nil {
		t.Fatal(err)
	}
	size := loaded.Splits[quality.SplitTuning]
	if report.Split != quality.SplitTuning || report.Mode != quality.ModeEngine || report.PolicyVersion == "" || report.Legitimate.Total != size.Legitimate || report.Violations.Total != size.Violations {
		t.Fatalf("report header: %+v %+v", report.Legitimate, report.Violations)
	}
	if !strings.Contains(errs, "tuning split") {
		t.Fatalf("progress line: %q", errs)
	}
}
