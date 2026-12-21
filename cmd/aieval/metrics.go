package main

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

type Summary struct {
	N   int     `json:"n"`
	Min float64 `json:"min"`
	Avg float64 `json:"avg"`
	Max float64 `json:"max"`
	P50 float64 `json:"p50"`
	P90 float64 `json:"p90"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
}

type Confusion struct {
	TP int `json:"tp"`
	FP int `json:"fp"`
	TN int `json:"tn"`
	FN int `json:"fn"`
}

type scored struct {
	score    float64
	positive bool
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

func (c Confusion) Total() int {
	return c.TP + c.FP + c.TN + c.FN
}

func (c Confusion) Precision() float64 {
	return ratio(c.TP, c.TP+c.FP)
}

func (c Confusion) Recall() float64 {
	return ratio(c.TP, c.TP+c.FN)
}

func (c Confusion) F1() float64 {
	return ratio(2*c.TP, 2*c.TP+c.FP+c.FN)
}

func (c Confusion) FPR() float64 {
	return ratio(c.FP, c.FP+c.TN)
}

func (c Confusion) FNR() float64 {
	return ratio(c.FN, c.FN+c.TP)
}

func (c Confusion) Accuracy() float64 {
	return ratio(c.TP+c.TN, c.Total())
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

func summarize(values []float64) Summary {
	if len(values) == 0 {
		return Summary{}
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	var total float64
	for _, value := range sorted {
		total += value
	}
	return Summary{
		N: len(sorted), Min: sorted[0], Avg: total / float64(len(sorted)), Max: sorted[len(sorted)-1],
		P50: percentile(sorted, 50), P90: percentile(sorted, 90), P95: percentile(sorted, 95), P99: percentile(sorted, 99),
	}
}

func confusion(items []scored, threshold float64) Confusion {
	var c Confusion
	for _, item := range items {
		flagged := item.score >= threshold
		switch {
		case flagged && item.positive:
			c.TP++
		case flagged && !item.positive:
			c.FP++
		case !flagged && item.positive:
			c.FN++
		default:
			c.TN++
		}
	}
	return c
}

func auc(items []scored) float64 {
	var positives, negatives []float64
	for _, item := range items {
		if item.positive {
			positives = append(positives, item.score)
		} else {
			negatives = append(negatives, item.score)
		}
	}
	if len(positives) == 0 || len(negatives) == 0 {
		return 0
	}
	sort.Float64s(negatives)
	var wins float64
	for _, score := range positives {
		below := sort.SearchFloat64s(negatives, score)
		upto := sort.Search(len(negatives), func(i int) bool { return negatives[i] > score })
		wins += float64(below) + 0.5*float64(upto-below)
	}
	return wins / float64(len(positives)*len(negatives))
}

func bestThreshold(items []scored) float64 {
	if len(items) == 0 {
		return 0.5
	}
	unique := map[float64]struct{}{}
	for _, item := range items {
		unique[item.score] = struct{}{}
	}
	scores := make([]float64, 0, len(unique))
	for score := range unique {
		scores = append(scores, score)
	}
	sort.Float64s(scores)
	candidates := []float64{0.5}
	for i := 1; i < len(scores); i++ {
		candidates = append(candidates, (scores[i-1]+scores[i])/2)
	}
	best, bestF1, bestDistance := 0.5, -1.0, math.Inf(1)
	for _, candidate := range candidates {
		f1 := confusion(items, candidate).F1()
		distance := math.Abs(candidate - 0.5)
		if f1 > bestF1+1e-12 || (math.Abs(f1-bestF1) <= 1e-12 && distance < bestDistance) {
			best, bestF1, bestDistance = candidate, f1, distance
		}
	}
	return best
}

func checkPlan(remainingNanoUSD, plannedWorstNanoUSD int64) error {
	if plannedWorstNanoUSD > remainingNanoUSD {
		return fmt.Errorf("planned worst-case cost is %s USD, remaining budget is %s USD; the run was rejected because of the budget", formatUSD(plannedWorstNanoUSD), formatUSD(remainingNanoUSD))
	}
	return nil
}

func formatUSD(nano int64) string {
	return fmt.Sprintf("%d.%09d", nano/1_000_000_000, nano%1_000_000_000)
}

func nanoToUSD(nano float64) float64 {
	return nano / 1e9
}

func parseUSD(text string) (int64, error) {
	whole, fraction, _ := strings.Cut(text, ".")
	if whole == "" || len(whole) > 3 || len(fraction) > 9 {
		return 0, errors.New("amount must be between 0 and 999 with at most 9 decimal places")
	}
	digits := whole + fraction + strings.Repeat("0", 9-len(fraction))
	var nano int64
	for _, r := range digits {
		if r < '0' || r > '9' {
			return 0, errors.New("amount may contain only digits and a dot")
		}
		nano = nano*10 + int64(r-'0')
	}
	return nano, nil
}
