package ai

import (
	"math"
	"testing"
)

func TestCostIsExactAndNeverWrapsAround(t *testing.T) {
	top := Price{InputNanoUSDPerMTok: 1_000_000_000_000_000, CachedInputNanoUSDPerMTok: 1_000_000_000_000_000, OutputNanoUSDPerMTok: 1_000_000_000_000_000}
	for name, tc := range map[string]struct {
		price                 Price
		input, cached, output int64
		want                  int64
	}{
		"small call":                       {Price{InputNanoUSDPerMTok: 2_000_000_000, OutputNanoUSDPerMTok: 6_000_000_000}, 210, 0, 12, 492_000},
		"rounds up":                        {Price{InputNanoUSDPerMTok: 1}, 1, 0, 0, 1},
		"cached part at its own price":     {Price{InputNanoUSDPerMTok: 10, CachedInputNanoUSDPerMTok: 1}, 1_000_000, 400_000, 0, 7},
		"cached above input is capped":     {Price{InputNanoUSDPerMTok: 10, CachedInputNanoUSDPerMTok: 1}, 1_000_000, 2_000_000, 0, 1},
		"negative counts are nothing":      {Price{InputNanoUSDPerMTok: 10, OutputNanoUSDPerMTok: 10}, -5, -5, -5, 0},
		"product above the 64 bit range":   {top, 9_000_000_000, 0, 0, 9_000_000_000_000_000_000},
		"result above the 64 bit range":    {top, 10_000_000_000, 0, 0, math.MaxInt64},
		"sum of the parts above the range": {top, 5_000_000_000, 0, 5_000_000_000, math.MaxInt64},
		"largest numbers there are":        {top, math.MaxInt64, 0, math.MaxInt64, math.MaxInt64},
	} {
		if got := tc.price.Cost(tc.input, tc.cached, tc.output); got != tc.want {
			t.Errorf("%s: cost %d, expected %d", name, got, tc.want)
		}
	}
	previous := int64(0)
	for shift := range 63 {
		cost := top.Cost(int64(1)<<shift, 0, int64(1)<<shift)
		if cost < previous || cost <= 0 {
			t.Fatalf("more tokens must never cost less: 2^%d tokens cost %d after %d", shift, cost, previous)
		}
		previous = cost
	}
}
