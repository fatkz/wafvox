package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/gateway"
	"wafcore/internal/modelwire"
)

var modelThreshold = regexp.MustCompile(`^0\.[0-9]{1,4}$`)

type modelSettings struct {
	mode      string
	scope     string
	threshold float64
	timeout   time.Duration
	fields    int
	slots     int
	log       string
}

func modelNumber(getenv func(string) string, key string, fallback, low, high int) (int, error) {
	raw := getenv(key)
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < low || value > high {
		return 0, fmt.Errorf("%s must be a whole number from %d to %d", key, low, high)
	}
	return value, nil
}

func modelLimits(getenv func(string) string) (modelSettings, bool, error) {
	out := modelSettings{scope: gateway.ModelScopeAllowed, threshold: 0.80, log: getenv("AGENT_MODEL_DECISION_LOG")}
	enabled := false
	switch raw := getenv("AGENT_MODEL_DECISION"); raw {
	case "", "off":
	case gateway.ModelObserve, gateway.ModelEnforce:
		out.mode, enabled = raw, true
	default:
		return out, false, errors.New("AGENT_MODEL_DECISION must be off, observe or enforce")
	}
	if raw := getenv("AGENT_MODEL_DECISION_THRESHOLD"); raw != "" {
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil || !modelThreshold.MatchString(raw) || value < 0.50 || value > 0.99 {
			return out, false, errors.New("AGENT_MODEL_DECISION_THRESHOLD must be a decimal from 0.50 to 0.99")
		}
		out.threshold = value
	}
	switch raw := getenv("AGENT_MODEL_DECISION_SCOPE"); raw {
	case "":
	case gateway.ModelScopeAllowed, gateway.ModelScopeAll:
		out.scope = raw
	default:
		return out, false, errors.New("AGENT_MODEL_DECISION_SCOPE must be allowed or all")
	}
	wait, err := modelNumber(getenv, "AGENT_MODEL_DECISION_TIMEOUT_MS", 3000, 100, 10000)
	if err != nil {
		return out, false, err
	}
	out.timeout = time.Duration(wait) * time.Millisecond
	if out.fields, err = modelNumber(getenv, "AGENT_MODEL_DECISION_MAX_FIELDS", modelwire.MaxSamples, 1, modelwire.MaxSamples); err != nil {
		return out, false, err
	}
	if out.slots, err = modelNumber(getenv, "AGENT_MODEL_DECISION_CONCURRENCY", 32, 1, 256); err != nil {
		return out, false, err
	}
	return out, enabled, nil
}

func modelFailure(err error) error {
	var known *gateway.JudgeFailure
	var rejected *agentlink.Rejected
	switch {
	case errors.As(err, &known):
		return err
	case errors.Is(err, agentlink.ErrIdentity):
		return &gateway.JudgeFailure{Class: gateway.ModelClassIdentity}
	case errors.As(err, &rejected) && rejected.Status == http.StatusTooManyRequests:
		return &gateway.JudgeFailure{Class: modelwire.ClassRateLimited}
	case errors.As(err, &rejected):
		return &gateway.JudgeFailure{Class: gateway.ModelClassRejected}
	}
	return &gateway.JudgeFailure{Class: gateway.ModelClassTransport}
}

type modelDecisions struct {
	judge   *gateway.Judge
	file    *os.File
	decider *agentlink.Decider
	flush   func(context.Context) bool
}

func (m *modelDecisions) close() {
	if m == nil {
		return
	}
	if m.flush != nil {
		limited, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		m.flush(limited)
		cancel()
	}
	if m.file != nil {
		m.file.Close()
	}
	m.decider.Close()
}

func modelFor(out io.Writer, link agentlink.Link, linked bool, samples gateway.Inliner, getenv func(string) string) (*modelDecisions, error) {
	settings, enabled, err := modelLimits(getenv)
	if err != nil || !enabled {
		return nil, err
	}
	if !linked || samples == nil {
		return nil, errors.New("AGENT_MODEL_DECISION needs an agent that is linked to a control plane (AGENT_CONTROL_URL)")
	}
	decider := link.Decider(func() (*agentlink.Identity, error) { return agentlink.Load(stateDir()) })
	m := &modelDecisions{decider: decider, judge: &gateway.Judge{
		Mode: settings.mode, Scope: settings.scope, Threshold: settings.threshold, MaxFields: settings.fields,
		Concurrency: settings.slots, Timeout: settings.timeout, Samples: samples,
		Ask: func(ctx context.Context, in modelwire.Request) (modelwire.Reply, error) {
			reply, err := decider.Decide(ctx, in)
			if err != nil {
				return modelwire.Reply{}, modelFailure(err)
			}
			return reply, nil
		},
	}}
	if settings.log != "" {
		file, err := os.OpenFile(settings.log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, errors.New("AGENT_MODEL_DECISION_LOG could not be opened for writing")
		}
		m.file, m.judge.Log = file, file
	}
	fmt.Fprintf(out, "model decision mode %s, scope %s, threshold %s, timeout %s, at most %d fields per request, %d requests at once\n",
		settings.mode, settings.scope, strconv.FormatFloat(settings.threshold, 'f', -1, 64), settings.timeout, settings.fields, settings.slots)
	return m, nil
}

func modelStatus(gw *gateway.Gateway) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		stats, _ := gw.ModelDecisions()
		json.NewEncoder(w).Encode(stats)
	}
}
