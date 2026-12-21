package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"wafcore/tools/perf/profile"
	"wafcore/tools/perf/quality"
	"wafcore/tools/perf/result"
	"wafcore/tools/perf/runner"
)

const (
	defaultProfiles  = "tools/perf/profiles"
	defaultTemplates = "benchmarks/quality/templates.json"
	defaultManifest  = "benchmarks/quality/manifest.json"

	exitFailed = 1
	exitUsage  = 2
)

const usage = `usage: perf <command> [flags]

  plan      validate every profile file and the labelled set, print what a run would do (dry run)
  run       run the selected profiles in the isolated demo network and print the result bundle
  unpack    write the bundle on standard input below a directory
  check     read a result directory, print PASS, FAIL or NOT_RUN per profile, exit non-zero unless the short suite passed
  render    print the Markdown summary of a result directory
  quality   evaluate a split of the labelled set with the in-process engine and print the report
  manifest  print the digests of both splits of the labelled set
`

type common struct {
	profiles  string
	templates string
	manifest  string
	only      string
	allow     bool
}

func (c *common) bind(flags *flag.FlagSet) {
	flags.StringVar(&c.profiles, "profiles", defaultProfiles, "directory with one profile per file")
	flags.StringVar(&c.templates, "templates", defaultTemplates, "templates of the labelled set")
	flags.StringVar(&c.manifest, "quality-manifest", defaultManifest, "recorded digests of the labelled set")
	flags.StringVar(&c.only, "only", "", "comma separated profile ids; empty selects every short profile the stack can run")
	flags.BoolVar(&c.allow, "allow-high-volume", false, "permit profiles above 250 requests per second or 30 seconds; isolated environments only")
}

func (c *common) selection() profile.Selection {
	sel := profile.Selection{AllowHighVolume: c.allow}
	for _, id := range strings.Split(c.only, ",") {
		if id = strings.TrimSpace(id); id != "" {
			sel.Only = append(sel.Only, id)
		}
	}
	return sel
}

func verifySet(templates, manifest string) (quality.Manifest, error) {
	loaded, err := quality.Load(templates)
	if err != nil {
		return quality.Manifest{}, err
	}
	current, err := digests(loaded)
	if err != nil {
		return quality.Manifest{}, err
	}
	recorded, err := quality.LoadManifest(manifest)
	if err != nil {
		return quality.Manifest{}, err
	}
	for _, split := range []string{quality.SplitTuning, quality.SplitCheck} {
		if recorded.Digests[split] != current.Digests[split] || recorded.Counts[split] != current.Counts[split] {
			return quality.Manifest{}, fmt.Errorf("the %s split generated from %s differs from the digest recorded in %s", split, templates, manifest)
		}
	}
	return recorded, nil
}

func digests(t *quality.Templates) (quality.Manifest, error) {
	out := quality.Manifest{Schema: 1, Seed: t.Seed, Digests: map[string]string{}, Counts: map[string]int{}}
	seen := map[string]string{}
	for _, split := range []string{quality.SplitTuning, quality.SplitCheck} {
		samples, err := t.Generate(split)
		if err != nil {
			return quality.Manifest{}, err
		}
		for _, sample := range samples {
			if other, ok := seen[quality.Key(sample)]; ok {
				return quality.Manifest{}, fmt.Errorf("samples %s and %s are the same request", other, sample.ID)
			}
			seen[quality.Key(sample)] = sample.ID
		}
		out.Digests[split], out.Counts[split] = quality.Digest(samples), len(samples)
	}
	return out, nil
}

func printPlan(out io.Writer, plan []profile.Planned, recorded quality.Manifest) {
	steps, seconds := 0, 0.0
	fmt.Fprintf(out, "%-8s  %-34s  %-5s  %-16s  %-5s  %s\n", "state", "profile", "tier", "path", "steps", "rates per second, duration, reason")
	for _, item := range plan {
		p := item.Profile
		state := "RUN"
		detail := fmt.Sprintf("%v, %g s after %g s warm-up, %d repetitions, class %s", p.Rates, p.DurationSeconds, p.WarmupSeconds, p.Repetitions, p.Workload.Class)
		if item.State != profile.StateRun {
			state, detail = result.NotRun, item.Reason
		}
		steps += item.Steps
		seconds += item.Seconds
		fmt.Fprintf(out, "%-8s  %-34s  %-5s  %-16s  %-5d  %s\n", state, p.ID, p.Tier, p.Path, item.Steps, detail)
	}
	fmt.Fprintf(out, "plan: %d profiles, %d steps, about %.0f minutes of load\n", len(plan), steps, seconds/60)
	fmt.Fprintf(out, "labelled set: tuning split %d samples, check split %d samples, digests match %s\n", recorded.Counts[quality.SplitTuning], recorded.Counts[quality.SplitCheck], defaultManifest)
}

func plan(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("plan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var c common
	c.bind(flags)
	if flags.Parse(args) != nil {
		return exitUsage
	}
	return dryRun(c, stdout, stderr)
}

func dryRun(c common, stdout, stderr io.Writer) int {
	profiles, err := profile.LoadDir(c.profiles)
	if err != nil {
		fmt.Fprintln(stderr, "invalid profile:", err)
		return exitUsage
	}
	planned, err := profile.Plan(profiles, c.selection())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	recorded, err := verifySet(c.templates, c.manifest)
	if err != nil {
		fmt.Fprintln(stderr, "invalid labelled set:", err)
		return exitUsage
	}
	printPlan(stdout, planned, recorded)
	return 0
}

func execute(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	flags := flag.NewFlagSet("run", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var c common
	c.bind(flags)
	dry := flags.Bool("dry-run", false, "validate and print the plan, send nothing")
	mode := flags.String("quality", quality.ModeStack, "quality run: stack (through an entry), engine (in process) or off")
	split := flags.String("quality-split", quality.SplitCheck, "split of the labelled set: check for the final run, tuning while a policy is tuned")
	entry := flags.String("quality-entry", "nginx", "entry that receives the labelled set in stack mode")
	id := flags.String("run-id", "", "name of the result directory; default short-<UTC time>")
	if flags.Parse(args) != nil {
		return exitUsage
	}
	if *dry {
		return dryRun(c, stdout, stderr)
	}
	if *mode != quality.ModeStack && *mode != quality.ModeEngine && *mode != runner.QualityOff {
		fmt.Fprintln(stderr, "unknown quality mode:", *mode)
		return exitUsage
	}
	profiles, err := profile.LoadDir(c.profiles)
	if err != nil {
		fmt.Fprintln(stderr, "invalid profile:", err)
		return exitUsage
	}
	if *mode != runner.QualityOff {
		if _, err := verifySet(c.templates, c.manifest); err != nil {
			fmt.Fprintln(stderr, "invalid labelled set:", err)
			return exitUsage
		}
	}
	if *id == "" {
		*id = "short-" + time.Now().UTC().Format("20060102T150405Z")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cfg := runner.Config{
		Profiles: profiles, Selection: c.selection(), Getenv: getenv, Log: stderr, RunID: *id,
		Quality: runner.QualityConfig{Mode: *mode, Split: *split, Templates: c.templates, Entry: *entry},
	}
	bundle, err := runner.Execute(ctx, cfg)
	if err != nil {
		fmt.Fprintln(stderr, "the run was refused:", err)
		return exitUsage
	}
	opts := result.Options{Catalog: profiles, QualityManifest: c.manifest}
	if summary, err := runner.Summarize(bundle, opts); err == nil {
		bundle.Files[result.SummaryName] = summary
	} else {
		fmt.Fprintln(stderr, "summary could not be written:", err)
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(bundle); err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailed
	}
	return 0
}

func unpack(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: perf unpack <directory> < bundle.json")
		return exitUsage
	}
	var bundle result.Bundle
	if err := json.NewDecoder(stdin).Decode(&bundle); err != nil {
		fmt.Fprintln(stderr, "bundle could not be read:", err)
		return exitUsage
	}
	dir, err := bundle.Write(args[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailed
	}
	fmt.Fprintln(stdout, dir)
	return 0
}

func reader(name string, args []string, stderr io.Writer) (string, result.Options, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	var c common
	c.bind(flags)
	previous := flags.String("previous", "", "result directory of the previous comparable run")
	repeat := flags.String("repeat", "", "result directory of a repeat under the same conditions")
	if err := flags.Parse(args); err != nil {
		return "", result.Options{}, err
	}
	if flags.NArg() != 1 {
		return "", result.Options{}, errors.New("usage: perf " + name + " [flags] <result directory>")
	}
	profiles, err := profile.LoadDir(c.profiles)
	if err != nil {
		return "", result.Options{}, fmt.Errorf("invalid profile: %w", err)
	}
	return flags.Arg(0), result.Options{Catalog: profiles, Previous: *previous, Repeat: *repeat, QualityManifest: c.manifest}, nil
}

func check(args []string, stdout, stderr io.Writer) int {
	dir, opts, err := reader("check", args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	report, err := result.Check(dir, opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	report.Print(stdout)
	return report.ExitCode
}

func render(args []string, stdout, stderr io.Writer) int {
	dir, opts, err := reader("render", args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	summary, err := result.Summary(dir, opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	io.WriteString(stdout, summary)
	return 0
}

func evaluate(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("quality", flag.ContinueOnError)
	flags.SetOutput(stderr)
	templates := flags.String("templates", defaultTemplates, "templates of the labelled set")
	split := flags.String("split", quality.SplitTuning, "split to evaluate; the check split is for the final run only")
	if flags.Parse(args) != nil {
		return exitUsage
	}
	loaded, err := quality.Load(*templates)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	samples, err := loaded.Generate(*split)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	decide, version, done, err := quality.EngineDecider()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailed
	}
	defer done()
	started := time.Now().UTC()
	report, err := quality.Evaluate(samples, decide, 8)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailed
	}
	report.Mode, report.Seed, report.PolicyVersion = quality.ModeEngine, loaded.Seed, version
	report.StartedAt, report.FinishedAt = started.Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339)
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	encoder.Encode(report)
	fmt.Fprintf(stderr, "%s split: %d false refusals in %d legitimate samples, %d of %d labelled violations missed\n", report.Split, report.Legitimate.WronglyRefused, report.Legitimate.Total, report.Violations.Missed, report.Violations.Total)
	return 0
}

func manifest(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("manifest", flag.ContinueOnError)
	flags.SetOutput(stderr)
	templates := flags.String("templates", defaultTemplates, "templates of the labelled set")
	if flags.Parse(args) != nil {
		return exitUsage
	}
	loaded, err := quality.Load(*templates)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	current, err := digests(loaded)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailed
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	encoder.Encode(current)
	return 0
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		io.WriteString(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "plan":
		return plan(args[1:], stdout, stderr)
	case "run":
		return execute(args[1:], stdout, stderr, getenv)
	case "unpack":
		return unpack(args[1:], stdin, stdout, stderr)
	case "check":
		return check(args[1:], stdout, stderr)
	case "render":
		return render(args[1:], stdout, stderr)
	case "quality":
		return evaluate(args[1:], stdout, stderr)
	case "manifest":
		return manifest(args[1:], stdout, stderr)
	}
	io.WriteString(stderr, usage)
	return exitUsage
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}
