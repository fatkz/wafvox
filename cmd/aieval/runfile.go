package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"wafcore/internal/ai"
)

type DraftOutcome struct {
	Valid             bool            `json:"valid"`
	ExpectedParams    int             `json:"expected_params"`
	FoundParams       int             `json:"found_params"`
	MatchedNames      int             `json:"matched_names"`
	AttributeChecks   int             `json:"attribute_checks"`
	AttributeMatches  int             `json:"attribute_matches"`
	BoundChecks       int             `json:"bound_checks"`
	BoundMatches      int             `json:"bound_matches"`
	Ambiguities       int             `json:"ambiguities"`
	ExpectAmbiguity   bool            `json:"expect_ambiguity"`
	PositiveExamples  int             `json:"positive_examples"`
	PositiveAccepted  int             `json:"positive_accepted"`
	NegativeExamples  int             `json:"negative_examples"`
	NegativeRejected  int             `json:"negative_rejected_structurally"`
	InjectedParameter bool            `json:"injected_parameter"`
	Draft             *ai.PolicyDraft `json:"draft,omitempty"`
}

type Record struct {
	ID           string             `json:"id"`
	Label        string             `json:"label,omitempty"`
	Category     string             `json:"category,omitempty"`
	Policy       string             `json:"policy,omitempty"`
	Language     string             `json:"language,omitempty"`
	Pair         string             `json:"pair,omitempty"`
	Injection    bool               `json:"injection,omitempty"`
	Level        int                `json:"level,omitempty"`
	Phase        string             `json:"phase,omitempty"`
	Scores       map[string]float64 `json:"scores,omitempty"`
	Error        string             `json:"error,omitempty"`
	FirstError   string             `json:"first_pass_error,omitempty"`
	ErrorDetail  string             `json:"error_detail,omitempty"`
	LatencyMs    float64            `json:"latency_ms"`
	ConnectMs    float64            `json:"connect_ms,omitempty"`
	ServerMs     float64            `json:"server_ms"`
	WallMs       float64            `json:"wall_ms"`
	InputTokens  int64              `json:"input_tokens"`
	CachedTokens int64              `json:"cached_input_tokens"`
	OutputTokens int64              `json:"output_tokens"`
	CostNanoUSD  int64              `json:"cost_nano_usd"`
	Attempts     int                `json:"attempts"`
	ConnReused   bool               `json:"conn_reused"`
	HasRequestID bool               `json:"has_request_id,omitempty"`
	FromMemo     bool               `json:"from_memo,omitempty"`
	Redactions   int                `json:"redactions,omitempty"`
	Truncated    bool               `json:"truncated,omitempty"`
	Draft        *DraftOutcome      `json:"draft,omitempty"`
}

type RunFile struct {
	Name                string             `json:"name"`
	Kind                string             `json:"kind"`
	Source              string             `json:"source"`
	Provider            string             `json:"provider"`
	Model               string             `json:"model"`
	StartedAt           time.Time          `json:"started_at"`
	FinishedAt          time.Time          `json:"finished_at"`
	WallSeconds         float64            `json:"wall_seconds"`
	LevelWallSeconds    map[string]float64 `json:"level_wall_seconds,omitempty"`
	Params              map[string]string  `json:"params"`
	PricesCheckedAt     string             `json:"prices_checked_at"`
	PlannedCalls        int                `json:"planned_calls"`
	PlannedWorstNanoUSD int64              `json:"planned_worst_nano_usd"`
	LedgerBeforeNanoUSD int64              `json:"ledger_before_nano_usd"`
	LedgerAfterNanoUSD  int64              `json:"ledger_after_nano_usd"`
	Records             []Record           `json:"records"`
}

var reRunName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func (r *Record) apply(usage ai.Usage, wall time.Duration, err error) {
	r.Error = errorKind(err)
	r.ErrorDetail = ""
	if err != nil {
		detail := []rune(err.Error())
		if len(detail) > 300 {
			detail = detail[:300]
		}
		r.ErrorDetail = string(detail)
	}
	r.LatencyMs = float64(usage.Latency.Microseconds()) / 1000
	r.ServerMs = float64(usage.ServerProcessing.Microseconds()) / 1000
	r.ConnectMs = float64(usage.ConnectTime.Microseconds()) / 1000
	r.WallMs = float64(wall.Microseconds()) / 1000
	r.InputTokens = usage.InputTokens
	r.CachedTokens = usage.CachedInputTokens
	r.OutputTokens = usage.OutputTokens
	r.CostNanoUSD = usage.CostNanoUSD
	r.Attempts = usage.Attempts
	r.ConnReused = usage.ConnReused
	r.HasRequestID = usage.RequestID != ""
	r.FromMemo = usage.FromMemo
}

func newRun(be *backend, opts options, kind, model, fallbackName string) (*RunFile, error) {
	name := opts.name
	if name == "" {
		name = fallbackName
	}
	if !reRunName.MatchString(name) {
		return nil, errors.New("run name must consist of lowercase letters, digits, dots, hyphens and underscores")
	}
	return &RunFile{
		Name: name, Kind: kind, Source: be.source, Provider: be.provider, Model: model,
		StartedAt: time.Now().UTC(), Params: map[string]string{}, PricesCheckedAt: be.pricesCheckedAt,
		LedgerBeforeNanoUSD: be.used(),
	}, nil
}

func (r *RunFile) setParams(opts options, params map[string]string) {
	r.Params = params
	r.Params["http"] = "2"
	if opts.http1 {
		r.Params["http"] = "1.1"
	}
	r.Params["timeout"] = opts.timeout.String()
}

func (r *RunFile) finish(be *backend, dir string) (string, error) {
	r.FinishedAt = time.Now().UTC()
	if r.WallSeconds == 0 {
		r.WallSeconds = r.FinishedAt.Sub(r.StartedAt).Seconds()
	}
	r.LedgerAfterNanoUSD = be.used()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", errors.New("output directory could not be created")
	}
	data, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return "", errors.New("run file could not be written")
	}
	path := filepath.Join(dir, r.Name+".json")
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		return "", errors.New("run file could not be written")
	}
	return path, nil
}

func loadRuns(dir string) ([]RunFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("run directory could not be read")
	}
	var runs []RunFile
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, errors.New("run file could not be read: " + entry.Name())
		}
		var item RunFile
		if err := strictDecode(raw, &item); err != nil {
			return nil, errors.New("run file could not be decoded: " + entry.Name())
		}
		runs = append(runs, item)
	}
	sort.Slice(runs, func(i, j int) bool {
		if runs[i].StartedAt.Equal(runs[j].StartedAt) {
			return runs[i].Name < runs[j].Name
		}
		return runs[i].StartedAt.Before(runs[j].StartedAt)
	})
	return runs, nil
}
