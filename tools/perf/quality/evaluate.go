package quality

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"wafcore/internal/engine"
	"wafcore/internal/starter"
)

const examplesPerKind = 200

type answer struct {
	out Outcome
	err error
}

func short(text string) string {
	if len(text) > 240 {
		return text[:240]
	}
	return text
}

func Evaluate(samples []Sample, decide Decider, workers int) (Report, error) {
	if len(samples) == 0 {
		return Report{}, errors.New("quality: no samples")
	}
	split := samples[0].Split
	for _, s := range samples {
		if s.Label != LabelLegitimate && s.Label != LabelViolation {
			return Report{}, fmt.Errorf("quality: sample %s has no label", s.ID)
		}
		if s.Split != split {
			return Report{}, fmt.Errorf("quality: samples of the splits %s and %s were given together", split, s.Split)
		}
		if s.Label == LabelViolation && s.Group != GroupSecurity && s.Group != GroupValidation {
			return Report{}, fmt.Errorf("quality: violation %s has no group", s.ID)
		}
	}
	answers := make([]answer, len(samples))
	next := make(chan int)
	var wg sync.WaitGroup
	for range max(workers, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				out, err := decide(samples[i])
				answers[i] = answer{out: out, err: err}
			}
		}()
	}
	for i := range samples {
		next <- i
	}
	close(next)
	wg.Wait()
	report := Report{
		Schema: 1, Split: split, Digest: Digest(samples), FalseRefusalTarget: FalseRefusalTarget, Confidence: Confidence,
		RequiredZeroErrorSamples: RequiredZeroErrorSamples(FalseRefusalTarget, Confidence), Method: Method, Examples: []Example{},
		SentToModel:            Measure{State: StateNotRun, Reason: "the evaluation did not read the review sampler"},
		RefusalsReachingOrigin: Measure{State: StateNotRun, Reason: "the evaluation did not read the origin counter"},
	}
	classes := map[string]*ClassStats{}
	shown := map[string]int{}
	note := func(s Sample, kind string, a answer) {
		if shown[kind] >= examplesPerKind {
			return
		}
		shown[kind]++
		example := Example{ID: s.ID, Class: s.Class, Kind: kind, Status: a.out.Status, Origin: a.out.Origin, Reason: a.out.Reason, Path: short(s.Path), Body: short(s.Body)}
		if a.err != nil {
			example.Reason = a.err.Error()
		}
		report.Examples = append(report.Examples, example)
	}
	for i, s := range samples {
		key := s.Label + "\x00" + s.Class
		c := classes[key]
		if c == nil {
			c = &ClassStats{Class: s.Class, Label: s.Label, Group: s.Group}
			classes[key] = c
		}
		c.Total++
		a := answers[i]
		expected := false
		for _, want := range s.Expect {
			expected = expected || want == a.out.Status
		}
		switch {
		case a.err != nil || !a.out.Refused && a.out.Status >= 500:
			c.Errors++
			note(s, "error", a)
		case a.out.Refused && s.Label == LabelLegitimate:
			c.Refused++
			c.WronglyRefused++
			note(s, "wrongly_refused", a)
		case a.out.Refused:
			c.Refused++
			c.Caught++
			if a.out.Origin != "" && a.out.Origin != s.Group || a.out.Origin == "" && !expected {
				c.CaughtOtherwise++
			}
		case s.Label == LabelViolation:
			c.Allowed++
			c.Missed++
			note(s, "missed", a)
		default:
			c.Allowed++
		}
	}
	keys := make([]string, 0, len(classes))
	for key := range classes {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		c := classes[key]
		answered, hits := c.Total-c.Errors, c.Caught
		totals := &report.Violations
		if c.Label == LabelLegitimate {
			hits, totals = c.WronglyRefused, &report.Legitimate
		}
		if answered > 0 {
			c.Rate = float64(hits) / float64(answered)
		}
		c.Low, c.High = Wilson(hits, answered)
		totals.Total += c.Total
		totals.Errors += c.Errors
		totals.Caught += c.Caught
		totals.Missed += c.Missed
		totals.WronglyRefused += c.WronglyRefused
		report.Classes = append(report.Classes, *c)
	}
	for _, totals := range []*Totals{&report.Legitimate, &report.Violations} {
		answered, hits := totals.Total-totals.Errors, totals.Caught
		if totals == &report.Legitimate {
			hits = totals.WronglyRefused
		}
		if answered > 0 {
			totals.Rate = float64(hits) / float64(answered)
		}
		totals.Low, totals.High = Wilson(hits, answered)
		totals.UpperBound = UpperBound(totals.WronglyRefused, answered, Confidence)
	}
	return report, nil
}

func EngineDecider() (Decider, string, func(), error) {
	bundle, err := starter.Bundle()
	if err != nil {
		return nil, "", nil, err
	}
	snap, err := engine.Compile(bundle)
	if err != nil {
		return nil, "", nil, err
	}
	decide := func(s Sample) (Outcome, error) {
		path, query, _ := strings.Cut(s.Path, "?")
		req := &engine.Request{
			ID: "req_01KCA0010025", Host: "shop.example.com", Method: s.Method, RawPath: path, RawQuery: query, Proto: "HTTP/1.1",
			RemoteAddr: "192.0.2.25", RemotePort: 44321, Header: http.Header{"User-Agent": {"wafvox-quality"}, "Accept": {"application/json"}},
		}
		if s.ContentType != "" {
			req.Header.Set("Content-Type", s.ContentType)
		}
		req.HasBody = s.Body != ""
		if plan := snap.Plan(s.Method, path); plan.Read && req.HasBody {
			if len(s.Body) > plan.Limit {
				req.BodyState = engine.BodyTooLarge
			} else {
				req.Body, req.BodyState = []byte(s.Body), engine.BodyComplete
			}
		}
		d := snap.Decide(req)
		if d.Action != engine.ActionBlock {
			return Outcome{Status: s.Expect[0]}, nil
		}
		return Outcome{Status: d.ClientStatus, Refused: true, Origin: d.Origin, Reason: d.ReasonCode + " " + d.RuleID + " " + d.Field}, nil
	}
	return decide, snap.Version(), snap.Close, nil
}
