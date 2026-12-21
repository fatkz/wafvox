package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/control/core"
	ledger "wafcore/internal/control/usage"
)

const usageCleanupBudget = 5 * time.Minute

func usageSetting(getenv func(string) string, name string, fallback, least, most int64) (int64, error) {
	text := strings.TrimSpace(getenv(name))
	if text == "" {
		return fallback, nil
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < least || value > most {
		return 0, fmt.Errorf("%s must be a whole number between %d and %d", name, least, most)
	}
	return value, nil
}

func loadUsageLimits(getenv func(string) string) (ledger.Limits, error) {
	limits := ledger.DefaultLimits()
	perMinute, err := usageSetting(getenv, "CONTROL_USAGE_REQUESTS_PER_MINUTE", int64(limits.RequestsPerMinute), 1, 1_000_000)
	if err != nil {
		return limits, err
	}
	inFlight, err := usageSetting(getenv, "CONTROL_USAGE_IN_FLIGHT", int64(limits.InFlight), 1, 1024)
	if err != nil {
		return limits, err
	}
	rows, err := usageSetting(getenv, "CONTROL_USAGE_STORED_ROWS", limits.StoredRows, 1000, 10_000_000_000)
	if err != nil {
		return limits, err
	}
	return ledger.Limits{RequestsPerMinute: int(perMinute), InFlight: int(inFlight), StoredRows: rows}, nil
}

func loadUsageSettle(getenv func(string) string) (time.Duration, error) {
	text := strings.TrimSpace(getenv("CONTROL_USAGE_SETTLE"))
	if text == "" {
		return ledger.DefaultSettle, nil
	}
	settle, err := time.ParseDuration(text)
	if err != nil || settle < time.Second || settle > 30*time.Minute {
		return 0, errors.New("CONTROL_USAGE_SETTLE must be a duration between 1s and 30m, for example 3m")
	}
	return settle, nil
}

func newUsage(app *core.App, limits ledger.Limits, settle time.Duration, out io.Writer, onMinutes ledger.MinuteHook) (*ledger.Service, error) {
	return ledger.New(ledger.Deps{Store: ledger.NewPostgres(app), Now: app.Now, Logger: slog.New(slog.NewTextHandler(out, nil)), Limits: limits, Settle: settle, OnMinutes: onMinutes})
}

func cleanUsage(ctx context.Context, svc *ledger.Service) {
	limited, cancel := context.WithTimeout(ctx, usageCleanupBudget)
	defer cancel()
	svc.Cleanup(limited)
}
