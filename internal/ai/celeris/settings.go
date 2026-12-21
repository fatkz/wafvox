package celeris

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
	ProviderName  = "celeris"
	ModelDraft    = "celeris-1"
	ModelDecision = "celeris-1.1-decision"
)

//go:embed settings.json
var embeddedSettings []byte

type ModelSettings struct {
	Price                 ai.Price
	RequestsPerMinute     int
	InputTokensPerMinute  int64
	OutputTokensPerMinute int64
	ContextTokens         int
}

type Settings struct {
	CheckedAt string
	Sources   map[string]string
	Models    map[string]ModelSettings
}

type rawModelSettings struct {
	InputUSDPerMTok       string `json:"input_usd_per_mtok"`
	CachedInputUSDPerMTok string `json:"cached_input_usd_per_mtok"`
	OutputUSDPerMTok      string `json:"output_usd_per_mtok"`
	RequestsPerMinute     int    `json:"requests_per_minute"`
	InputTokensPerMinute  int64  `json:"input_tokens_per_minute"`
	OutputTokensPerMinute int64  `json:"output_tokens_per_minute"`
	ContextTokens         int    `json:"context_tokens"`
}

type rawSettings struct {
	CheckedAt string                      `json:"checked_at"`
	Sources   map[string]string           `json:"sources"`
	Models    map[string]rawModelSettings `json:"models"`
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
		input, err := parseUSDPerMTok(model.InputUSDPerMTok)
		if err != nil {
			return Settings{}, err
		}
		cached, err := parseUSDPerMTok(model.CachedInputUSDPerMTok)
		if err != nil {
			return Settings{}, err
		}
		output, err := parseUSDPerMTok(model.OutputUSDPerMTok)
		if err != nil {
			return Settings{}, err
		}
		if model.RequestsPerMinute < 1 || model.InputTokensPerMinute < 1 || model.OutputTokensPerMinute < 1 || model.ContextTokens < 1 {
			return Settings{}, errors.New("rate limit in the operating settings is invalid")
		}
		settings.Models[name] = ModelSettings{
			Price:                 ai.Price{InputNanoUSDPerMTok: input, CachedInputNanoUSDPerMTok: cached, OutputNanoUSDPerMTok: output},
			RequestsPerMinute:     model.RequestsPerMinute,
			InputTokensPerMinute:  model.InputTokensPerMinute,
			OutputTokensPerMinute: model.OutputTokensPerMinute,
			ContextTokens:         model.ContextTokens,
		}
	}
	return settings, nil
}
