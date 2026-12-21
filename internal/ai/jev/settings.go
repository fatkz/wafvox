package jev

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"wafcore/internal/ai"
)

const (
	ProviderName = "jev"
	Model        = "jev-1.16.0"
	KeyVariable  = "TYPESAFE_API_KEY"
)

//go:embed settings.json
var embeddedSettings []byte

type PricePeriod struct {
	Name  string
	From  time.Time
	Until time.Time
	Price ai.Price
}

type ModelSettings struct {
	Prices                    []PricePeriod
	PerRequestContextTokens   int
	PerQuestionContextTokens  int
	LocalRequestsPerMinute    int
	LocalInputTokensPerMinute int64
}

type Settings struct {
	CheckedAt string
	Sources   map[string]string
	Models    map[string]ModelSettings
}

type rawPeriod struct {
	Name             string `json:"name"`
	From             string `json:"from"`
	Until            string `json:"until"`
	InputUSDPerMTok  string `json:"input_usd_per_mtok"`
	OutputUSDPerMTok string `json:"output_usd_per_mtok"`
}

type rawModel struct {
	PerRequestContextTokens   int         `json:"per_request_context_tokens"`
	PerQuestionContextTokens  int         `json:"per_question_context_tokens"`
	LocalRequestsPerMinute    int         `json:"local_requests_per_minute"`
	LocalInputTokensPerMinute int64       `json:"local_input_tokens_per_minute"`
	Prices                    []rawPeriod `json:"prices"`
}

type rawSettings struct {
	CheckedAt string              `json:"checked_at"`
	Sources   map[string]string   `json:"sources"`
	Models    map[string]rawModel `json:"models"`
}

func DefaultSettings() Settings {
	settings, err := ParseSettings(embeddedSettings)
	if err != nil {
		panic(err)
	}
	return settings
}

func parseUSDPerMTok(text string) (int64, error) {
	whole, fraction, _ := strings.Cut(text, ".")
	if whole == "" || len(whole) > 6 || len(fraction) > 9 {
		return 0, errors.New("price format is invalid")
	}
	digits := whole + fraction + strings.Repeat("0", 9-len(fraction))
	var nano int64
	for _, r := range digits {
		if r < '0' || r > '9' {
			return 0, errors.New("price format is invalid")
		}
		nano = nano*10 + int64(r-'0')
	}
	return nano, nil
}

func parsePeriods(raw []rawPeriod) ([]PricePeriod, error) {
	if len(raw) == 0 {
		return nil, errors.New("operating settings contain no price for the model")
	}
	periods := make([]PricePeriod, 0, len(raw))
	for index, item := range raw {
		input, err := parseUSDPerMTok(item.InputUSDPerMTok)
		if err != nil {
			return nil, err
		}
		output, err := parseUSDPerMTok(item.OutputUSDPerMTok)
		if err != nil {
			return nil, err
		}
		if item.Name == "" || input < 1 {
			return nil, errors.New("price period needs a name and a positive input price")
		}
		from, err := time.Parse(time.RFC3339, item.From)
		if err != nil {
			return nil, errors.New("price period start is invalid")
		}
		period := PricePeriod{Name: item.Name, From: from.UTC(), Price: ai.Price{InputNanoUSDPerMTok: input, CachedInputNanoUSDPerMTok: input, OutputNanoUSDPerMTok: output}}
		last := index == len(raw)-1
		if last != (item.Until == "") {
			return nil, errors.New("every price period except the last needs an end, and the last must stay open")
		}
		if !last {
			until, err := time.Parse(time.RFC3339, item.Until)
			if err != nil || !until.After(from) {
				return nil, errors.New("price period end is invalid")
			}
			period.Until = until.UTC()
		}
		if index > 0 && !period.From.Equal(periods[index-1].Until) {
			return nil, errors.New("price periods must follow each other without a gap or an overlap")
		}
		periods = append(periods, period)
	}
	return periods, nil
}

func ParseSettings(data []byte) (Settings, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var raw rawSettings
	if err := decoder.Decode(&raw); err != nil {
		return Settings{}, errors.New("operating settings could not be decoded")
	}
	if _, err := time.Parse("2006-01-02", raw.CheckedAt); err != nil {
		return Settings{}, errors.New("check date in the operating settings is invalid")
	}
	if len(raw.Models) == 0 {
		return Settings{}, errors.New("operating settings contain no models")
	}
	settings := Settings{CheckedAt: raw.CheckedAt, Sources: raw.Sources, Models: map[string]ModelSettings{}}
	for name, model := range raw.Models {
		periods, err := parsePeriods(model.Prices)
		if err != nil {
			return Settings{}, err
		}
		if model.PerQuestionContextTokens < 1 || model.PerRequestContextTokens < model.PerQuestionContextTokens {
			return Settings{}, errors.New("context limits in the operating settings are invalid")
		}
		if model.LocalRequestsPerMinute < 1 || model.LocalInputTokensPerMinute < 1 {
			return Settings{}, errors.New("pacing limits in the operating settings are invalid")
		}
		settings.Models[name] = ModelSettings{
			Prices:                    periods,
			PerRequestContextTokens:   model.PerRequestContextTokens,
			PerQuestionContextTokens:  model.PerQuestionContextTokens,
			LocalRequestsPerMinute:    model.LocalRequestsPerMinute,
			LocalInputTokensPerMinute: model.LocalInputTokensPerMinute,
		}
	}
	return settings, nil
}

func (m ModelSettings) highest() PricePeriod {
	var out PricePeriod
	for _, period := range m.Prices {
		if period.Price.InputNanoUSDPerMTok > out.Price.InputNanoUSDPerMTok {
			out = period
		}
	}
	return out
}

func (m ModelSettings) PriceAt(at time.Time) PricePeriod {
	for _, period := range m.Prices {
		if !at.Before(period.From) && (period.Until.IsZero() || at.Before(period.Until)) {
			return period
		}
	}
	return m.highest()
}

func (m ModelSettings) HighestPrice() ai.Price {
	return m.highest().Price
}
