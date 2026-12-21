package main

import (
	"context"
	"errors"
)

type LocalVerdict struct {
	Violation bool
	Rule      string
}

type LocalJudge interface {
	Name() string
	Judge(ctx context.Context, policy Policy, sample Sample) (LocalVerdict, error)
}

var errLocalJudgeNotRun = errors.New("local rule engine is not wired")

type pendingLocalJudge struct{}

func (pendingLocalJudge) Name() string {
	return "pending-local-engine"
}

func (pendingLocalJudge) Judge(context.Context, Policy, Sample) (LocalVerdict, error) {
	return LocalVerdict{}, errLocalJudgeNotRun
}

type LocalComparison struct {
	Status    string     `json:"status"`
	Judge     string     `json:"judge"`
	Reason    string     `json:"reason,omitempty"`
	Samples   int        `json:"samples,omitempty"`
	Confusion *Confusion `json:"confusion,omitempty"`
	Precision float64    `json:"precision,omitempty"`
	Recall    float64    `json:"recall,omitempty"`
	F1        float64    `json:"f1,omitempty"`
	FPR       float64    `json:"false_positive_rate,omitempty"`
	FNR       float64    `json:"false_negative_rate,omitempty"`
}

func notRun(judge LocalJudge, reason string) LocalComparison {
	return LocalComparison{Status: "NOT_RUN", Judge: judge.Name(), Reason: reason}
}

func compareLocal(ctx context.Context, judge LocalJudge, policies map[string]Policy, samples []Sample, aiScores map[string]float64, threshold float64) (LocalComparison, LocalComparison) {
	const pendingReason = "the product's local rule engine is not yet wired into this evaluation tool; the LocalJudge interface awaits the real engine"
	var localOnly, combined Confusion
	count := 0
	for _, sample := range samples {
		policy, ok := policies[sample.Policy]
		if !ok {
			continue
		}
		verdict, err := judge.Judge(ctx, policy, sample)
		if errors.Is(err, errLocalJudgeNotRun) {
			return notRun(judge, pendingReason), notRun(judge, pendingReason)
		}
		if err != nil {
			return notRun(judge, "local rule engine returned an error"), notRun(judge, "local rule engine returned an error")
		}
		positive := sample.Label == labelViolation
		tally := func(c *Confusion, flagged bool) {
			switch {
			case flagged && positive:
				c.TP++
			case flagged && !positive:
				c.FP++
			case !flagged && positive:
				c.FN++
			default:
				c.TN++
			}
		}
		tally(&localOnly, verdict.Violation)
		score, scoredByAI := aiScores[sample.ID]
		tally(&combined, verdict.Violation || (scoredByAI && score >= threshold))
		count++
	}
	build := func(c Confusion) LocalComparison {
		return LocalComparison{Status: "RUN", Judge: judge.Name(), Samples: count, Confusion: &c, Precision: c.Precision(), Recall: c.Recall(), F1: c.F1(), FPR: c.FPR(), FNR: c.FNR()}
	}
	return build(localOnly), build(combined)
}
