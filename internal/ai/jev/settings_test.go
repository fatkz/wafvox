package jev

import (
	"strings"
	"testing"
	"time"

	"wafcore/internal/ai"
)

func pinned(t *testing.T) ModelSettings {
	t.Helper()
	settings := DefaultSettings()
	model, found := settings.Models[Model]
	if !found || len(settings.Models) != 1 {
		t.Fatalf("the settings should define only the pinned model %s, got %d models", Model, len(settings.Models))
	}
	if len(model.Prices) != 2 {
		t.Fatalf("both the introductory and the standard price were expected, got %d periods", len(model.Prices))
	}
	return model
}

func TestSettingsCarryTheDocumentedPricesWithTheirDates(t *testing.T) {
	settings := DefaultSettings()
	if settings.CheckedAt != "2026-12-18" {
		t.Fatalf("the settings should record the day the documentation was read, got %q", settings.CheckedAt)
	}
	for name, page := range map[string]string{
		"api":     "https://docs.typesafe.ai/api/system-one",
		"models":  "https://docs.typesafe.ai/models",
		"errors":  "https://docs.typesafe.ai/api/errors",
		"retries": "https://docs.typesafe.ai/sdk/python/api/retries",
	} {
		if settings.Sources[name] != page {
			t.Fatalf("source %s should point to %s, got %q", name, page, settings.Sources[name])
		}
	}
	model := pinned(t)
	intro, standard := model.Prices[0], model.Prices[1]
	if intro.Name != "introductory" || !intro.From.Equal(time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)) || !intro.Until.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("the introductory rate should run from the launch to the end of 2026 UTC, got %+v", intro)
	}
	if intro.Price != (ai.Price{InputNanoUSDPerMTok: 21_000_000, CachedInputNanoUSDPerMTok: 21_000_000}) {
		t.Fatalf("the introductory rate should be 0.021 USD per million input tokens with free output, got %+v", intro.Price)
	}
	if standard.Name != "standard" || !standard.From.Equal(intro.Until) || !standard.Until.IsZero() {
		t.Fatalf("the standard rate should start when the introductory rate ends and stay open, got %+v", standard)
	}
	if standard.Price != (ai.Price{InputNanoUSDPerMTok: 42_000_000, CachedInputNanoUSDPerMTok: 42_000_000}) {
		t.Fatalf("the standard rate should be 0.042 USD per million input tokens with free output, got %+v", standard.Price)
	}
	if model.PerRequestContextTokens != 64000 || model.PerQuestionContextTokens != 32000 {
		t.Fatalf("the context limits should be 64k per request and 32k per question, got %d and %d", model.PerRequestContextTokens, model.PerQuestionContextTokens)
	}
	if model.LocalRequestsPerMinute < 1 || model.LocalInputTokensPerMinute < 1 {
		t.Fatalf("self-imposed pacing limits should be set, got %d and %d", model.LocalRequestsPerMinute, model.LocalInputTokensPerMinute)
	}
	if model.HighestPrice() != standard.Price {
		t.Fatalf("the highest listed price should be the standard rate, got %+v", model.HighestPrice())
	}
}

func TestPricePeriodIsChosenByTime(t *testing.T) {
	model := pinned(t)
	switchover := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		at   time.Time
		want string
	}{
		"launch instant":         {time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC), "introductory"},
		"inside the first rate":  {time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), "introductory"},
		"just before the switch": {switchover.Add(-time.Nanosecond), "introductory"},
		"the switch":             {switchover, "standard"},
		"years later":            {time.Date(2029, 3, 1, 0, 0, 0, 0, time.UTC), "standard"},
		"before the launch":      {time.Date(2026, 12, 15, 23, 59, 59, 0, time.UTC), "standard"},
	}
	for name, tc := range cases {
		if got := model.PriceAt(tc.at); got.Name != tc.want {
			t.Fatalf("%s: the %s rate was expected, got %q", name, tc.want, got.Name)
		}
	}
	if cost := model.PriceAt(switchover.Add(-time.Second)).Price.Cost(2_000_000, 0, 7_000_000); cost != 42_000_000 {
		t.Fatalf("two million input tokens at the introductory rate should cost 0.042 USD, got %d nano USD", cost)
	}
	if cost := model.PriceAt(switchover).Price.Cost(1, 0, 0); cost != 42 {
		t.Fatalf("one input token at the standard rate should cost 42 nano USD, got %d", cost)
	}
}

func TestInvalidSettingsAreRejected(t *testing.T) {
	period := func(name, from, until, price string) string {
		out := `{"name":"` + name + `","from":"` + from + `","input_usd_per_mtok":"` + price + `","output_usd_per_mtok":"0"`
		if until != "" {
			out += `,"until":"` + until + `"`
		}
		return out + `}`
	}
	document := func(date, model string, limits string, periods ...string) string {
		return `{"checked_at":"` + date + `","sources":{},"models":{"` + model + `":{"per_request_context_tokens":64000,"per_question_context_tokens":32000,` + limits + `,"prices":[` + strings.Join(periods, ",") + `]}}}`
	}
	limits := `"local_requests_per_minute":300,"local_input_tokens_per_minute":1000000`
	first := period("introductory", "2026-12-16T00:00:00Z", "2027-01-01T00:00:00Z", "0.021")
	last := period("standard", "2027-01-01T00:00:00Z", "", "0.042")
	valid := document("2026-12-18", Model, limits, first, last)
	parsed, err := ParseSettings([]byte(valid))
	if err != nil || len(parsed.Models[Model].Prices) != 2 || parsed.Models[Model].LocalRequestsPerMinute != 300 {
		t.Fatalf("a well-formed document should be accepted, got %v", err)
	}
	bad := map[string]string{
		"empty document":            `{}`,
		"not JSON":                  `prices`,
		"unknown member":            strings.Replace(valid, `"sources":{}`, `"sources":{},"discount":"0.5"`, 1),
		"unreadable check date":     document("yesterday", Model, limits, first, last),
		"no models":                 `{"checked_at":"2026-12-18","sources":{},"models":{}}`,
		"model without prices":      document("2026-12-18", Model, limits),
		"gap between periods":       document("2026-12-18", Model, limits, first, period("standard", "2027-02-01T00:00:00Z", "", "0.042")),
		"overlapping periods":       document("2026-12-18", Model, limits, first, period("standard", "2026-12-20T00:00:00Z", "", "0.042")),
		"periods out of order":      document("2026-12-18", Model, limits, last, first),
		"last period with an end":   document("2026-12-18", Model, limits, first, period("standard", "2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z", "0.042")),
		"end before start":          document("2026-12-18", Model, limits, period("introductory", "2026-12-16T00:00:00Z", "2026-12-01T00:00:00Z", "0.021"), last),
		"unreadable start":          document("2026-12-18", Model, limits, period("introductory", "launch day", "2027-01-01T00:00:00Z", "0.021"), last),
		"price that is not a count": document("2026-12-18", Model, limits, first, period("standard", "2027-01-01T00:00:00Z", "", "cheap")),
		"negative price":            document("2026-12-18", Model, limits, first, period("standard", "2027-01-01T00:00:00Z", "", "-1")),
		"free input":                document("2026-12-18", Model, limits, first, period("standard", "2027-01-01T00:00:00Z", "", "0")),
		"period without a name":     document("2026-12-18", Model, limits, first, period("", "2027-01-01T00:00:00Z", "", "0.042")),
		"missing pacing limits":     document("2026-12-18", Model, `"local_requests_per_minute":0,"local_input_tokens_per_minute":0`, first, last),
		"missing context limits":    strings.Replace(valid, `"per_question_context_tokens":32000`, `"per_question_context_tokens":0`, 1),
		"question above request":    strings.Replace(valid, `"per_question_context_tokens":32000`, `"per_question_context_tokens":99000`, 1),
	}
	for name, text := range bad {
		if _, err := ParseSettings([]byte(text)); err == nil {
			t.Fatalf("%s: the settings should be rejected: %s", name, text)
		}
	}
}
