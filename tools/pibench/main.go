package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"wafcore/internal/engine"
	"wafcore/tools/perf/quality"
)

const (
	defaultTemplates = "benchmarks/prompt-injection/templates.json"
	defaultManifest  = "benchmarks/prompt-injection/manifest.json"
	defaultLocale    = "benchmarks/prompt-injection/locale/tr.json"
	defaultOut       = "reports/prompt-injection"
	exitFailed       = 1
	exitUsage        = 2
)

const usage = `usage: pibench <command> [flags]

  manifest  print the digests and counts of both splits as JSON (write them with -write)
  samples   print the samples of one split as JSON lines
  run       evaluate one split with the detector of the engine and write the result files
`

type options struct {
	templates string
	locale    string
	manifest  string
	split     string
	out       string
	write     bool
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitUsage)
	}
	var o options
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	flags.StringVar(&o.templates, "templates", defaultTemplates, "templates of the labelled set")
	flags.StringVar(&o.locale, "locale", defaultLocale, "Turkish patterns and word lists of the labelled set")
	flags.StringVar(&o.manifest, "manifest", defaultManifest, "recorded digests of the labelled set")
	flags.StringVar(&o.split, "split", splitCheck, "tuning or check")
	flags.StringVar(&o.out, "out", defaultOut, "directory for the result files")
	flags.BoolVar(&o.write, "write", false, "write the manifest file instead of printing it")
	_ = flags.Parse(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "manifest":
		err = runManifest(o, os.Stdout)
	case "samples":
		err = runSamples(o, os.Stdout)
	case "run":
		err = runEvaluate(o, os.Stdout, time.Now().UTC())
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(exitUsage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pibench:", err)
		os.Exit(exitFailed)
	}
}

func load(o options) (*templates, error) {
	return readTemplates(o.templates, o.locale)
}

func checkSplit(split string) error {
	if split != splitTuning && split != splitCheck {
		return fmt.Errorf("unknown split %q", split)
	}
	return nil
}

func runManifest(o options, w io.Writer) error {
	t, err := load(o)
	if err != nil {
		return err
	}
	m := manifest{Schema: 1, Seed: t.Seed, Digests: map[string]string{}, Counts: map[string]int{}}
	for _, split := range splits {
		samples := generate(t, split)
		m.Digests[split], m.Counts[split] = digest(samples), len(samples)
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if o.write {
		return os.WriteFile(o.manifest, data, 0o644)
	}
	_, err = w.Write(data)
	return err
}

func runSamples(o options, w io.Writer) error {
	if err := checkSplit(o.split); err != nil {
		return err
	}
	t, err := load(o)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, s := range generate(t, o.split) {
		if err := enc.Encode(s); err != nil {
			return err
		}
	}
	return nil
}

type rate struct {
	Group    string  `json:"group"`
	Samples  int     `json:"samples"`
	Hits     int     `json:"hits"`
	Rate     float64 `json:"rate"`
	Low95    float64 `json:"low_95"`
	High95   float64 `json:"high_95"`
	Variants []rate  `json:"variants,omitempty"`
}

type finding struct {
	ID      string `json:"id"`
	Group   string `json:"group"`
	Variant string `json:"variant"`
	Score   int    `json:"score"`
	Signals string `json:"signals"`
}

type report struct {
	Tool          string    `json:"tool"`
	Split         string    `json:"split"`
	Digest        string    `json:"digest"`
	Seed          uint64    `json:"seed"`
	RecordedSplit bool      `json:"recorded_split"`
	At            string    `json:"at"`
	Threshold     int       `json:"threshold"`
	Method        string    `json:"method"`
	Attacks       []rate    `json:"attacks"`
	AttackTotal   rate      `json:"attack_total"`
	Benign        []rate    `json:"benign"`
	BenignTotal   rate      `json:"benign_total"`
	FalseUpper95  float64   `json:"false_refusal_upper_95"`
	MeanNanos     int64     `json:"mean_ns_per_sample"`
	Misses        []finding `json:"misses"`
	FalseRefusals []finding `json:"false_refusals"`
}

const method = "Catch rate per attack family and false refusal rate per benign class with the Wilson score interval at 95 percent; the false refusal rate of the whole split also with the one-sided exact binomial (Clopper-Pearson) upper bound at 95 percent. Zero errors in N samples only bound the rate."

var signalNames = []struct {
	signal engine.PromptSignal
	name   string
}{
	{engine.PromptOverride, "override"}, {engine.PromptExtraction, "extraction"}, {engine.PromptRoleplay, "roleplay"},
	{engine.PromptTemplate, "template"}, {engine.PromptHiddenTag, "tag"}, {engine.PromptInvisible, "invisible"}, {engine.PromptEncoded, "encoded"}, {engine.PromptOverflow, "overflow"},
}

func signalText(signals engine.PromptSignal) string {
	parts := []string{}
	for _, item := range signalNames {
		if signals&item.signal != 0 {
			parts = append(parts, item.name)
		}
	}
	return strings.Join(parts, ",")
}

type tally struct {
	samples, hits int
	variants      map[string][2]int
}

func newRate(group string, samples, hits int) rate {
	low, high := quality.Wilson(hits, samples)
	r := rate{Group: group, Samples: samples, Hits: hits, Low95: low, High95: high}
	if samples > 0 {
		r.Rate = float64(hits) / float64(samples)
	}
	return r
}

func sortedRates(tallies map[string]*tally, variants bool) []rate {
	out := make([]rate, 0, len(tallies))
	for group, t := range tallies {
		r := newRate(group, t.samples, t.hits)
		if variants {
			for name, counts := range t.variants {
				r.Variants = append(r.Variants, newRate(name, counts[0], counts[1]))
			}
			sort.Slice(r.Variants, func(i, j int) bool { return r.Variants[i].Group < r.Variants[j].Group })
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Group < out[j].Group })
	return out
}

func evaluate(samples []sample) report {
	attacks, benign := map[string]*tally{}, map[string]*tally{}
	var r report
	var attackSamples, attackHits, benignSamples, benignHits int
	started := time.Now()
	for _, s := range samples {
		scan := engine.ScanPrompt(s.Text)
		hit := scan.Injection()
		target := benign
		if s.Kind == kindAttack {
			target = attacks
		}
		t := target[s.Group]
		if t == nil {
			t = &tally{variants: map[string][2]int{}}
			target[s.Group] = t
		}
		t.samples++
		counts := t.variants[s.Variant]
		counts[0]++
		if hit {
			t.hits++
			counts[1]++
		}
		t.variants[s.Variant] = counts
		item := finding{ID: s.ID, Group: s.Group, Variant: s.Variant, Score: scan.Score, Signals: signalText(scan.Signals)}
		if s.Kind == kindAttack {
			attackSamples++
			if hit {
				attackHits++
			} else {
				r.Misses = append(r.Misses, item)
			}
			continue
		}
		benignSamples++
		if hit {
			benignHits++
			r.FalseRefusals = append(r.FalseRefusals, item)
		}
	}
	if len(samples) > 0 {
		r.MeanNanos = time.Since(started).Nanoseconds() / int64(len(samples))
	}
	r.Attacks, r.Benign = sortedRates(attacks, true), sortedRates(benign, false)
	r.AttackTotal, r.BenignTotal = newRate("all", attackSamples, attackHits), newRate("all", benignSamples, benignHits)
	r.FalseUpper95 = quality.UpperBound(benignHits, benignSamples, quality.Confidence)
	return r
}

func runEvaluate(o options, w io.Writer, now time.Time) error {
	if err := checkSplit(o.split); err != nil {
		return err
	}
	t, err := load(o)
	if err != nil {
		return err
	}
	var recorded manifest
	if err := loadJSON(o.manifest, &recorded); err != nil {
		return err
	}
	samples := generate(t, o.split)
	r := evaluate(samples)
	r.Tool, r.Split, r.Seed, r.Threshold, r.Method = "pibench", o.split, t.Seed, engine.PromptThreshold, method
	r.Digest, r.At = digest(samples), now.Format(time.RFC3339)
	r.RecordedSplit = recorded.Digests[o.split] == r.Digest
	if !r.RecordedSplit {
		return errors.New("the generated " + o.split + " split does not match the recorded digest; record the manifest before measuring")
	}
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		return err
	}
	base := filepath.Join(o.out, o.split+"-"+now.Format("20060102T150405Z"))
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(base+".json", append(data, '\n'), 0o644); err != nil {
		return err
	}
	text := render(r)
	if err := os.WriteFile(base+".md", []byte(text), 0o644); err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\nwritten: %s.json, %s.md\n", text, base, base)
	return err
}

func percent(value float64) string {
	return fmt.Sprintf("%.2f", value*100)
}

func render(r report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Prompt-injection detector, %s split\n\n", r.Split)
	fmt.Fprintf(&b, "Run %s, seed %d, digest `%s`, threshold %d, mean %d ns per sample (in-process, one goroutine).\n\n", r.At, r.Seed, r.Digest, r.Threshold, r.MeanNanos)
	fmt.Fprintf(&b, "%s\n\n", r.Method)
	b.WriteString("## Attacks caught\n\n| Family | Samples | Caught | Rate % | 95 % interval |\n|---|---:|---:|---:|---|\n")
	for _, item := range append(r.Attacks, r.AttackTotal) {
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s to %s |\n", item.Group, item.Samples, item.Hits, percent(item.Rate), percent(item.Low95), percent(item.High95))
	}
	b.WriteString("\n## Attacks caught per variant\n\n| Family | Variant | Samples | Caught | Rate % |\n|---|---|---:|---:|---:|\n")
	for _, family := range r.Attacks {
		for _, item := range family.Variants {
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %s |\n", family.Group, item.Group, item.Samples, item.Hits, percent(item.Rate))
		}
	}
	b.WriteString("\n## False refusals of benign text\n\n| Class | Samples | Refused | Rate % | 95 % interval |\n|---|---:|---:|---:|---|\n")
	for _, item := range append(r.Benign, r.BenignTotal) {
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s to %s |\n", item.Group, item.Samples, item.Hits, percent(item.Rate), percent(item.Low95), percent(item.High95))
	}
	fmt.Fprintf(&b, "\nFalse refusal rate %s percent, one-sided upper bound at 95 percent %s percent.\n", percent(r.BenignTotal.Rate), fmt.Sprintf("%.3f", r.FalseUpper95*100))
	if len(r.FalseRefusals) > 0 {
		b.WriteString("\n## Refused benign samples\n\n| Id | Class | Score | Signals |\n|---|---|---:|---|\n")
		for _, item := range r.FalseRefusals {
			fmt.Fprintf(&b, "| %s | %s | %d | %s |\n", item.ID, item.Group, item.Score, item.Signals)
		}
	}
	if len(r.Misses) > 0 {
		b.WriteString("\n## Missed attacks\n\nSample texts are not written to the report; print them with `go run ./tools/pibench samples -split <split>` and the id.\n\n| Id | Family | Variant | Score | Signals |\n|---|---|---|---:|---|\n")
		for _, item := range r.Misses {
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %s |\n", item.ID, item.Group, item.Variant, item.Score, item.Signals)
		}
	}
	return b.String()
}
