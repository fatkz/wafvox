package fleet

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const (
	DefaultRetention = 7 * 24 * time.Hour
	MinRetention     = 24 * time.Hour
	MaxRetention     = 365 * 24 * time.Hour
	sweepEvery       = time.Hour
	sweepBatch       = 500
	sweepTimeout     = 10 * time.Second
)

func ParseRetention(text string) (time.Duration, error) {
	text = strings.TrimSpace(text)
	switch text {
	case "":
		return DefaultRetention, nil
	case "off":
		return 0, nil
	}
	var period time.Duration
	if days, ok := strings.CutSuffix(text, "d"); ok {
		count, err := strconv.Atoi(days)
		if err != nil || count < 1 || count > 365 || days != strconv.Itoa(count) {
			return 0, errors.New("agent retention is invalid, use off, hours such as 168h or days such as 7d")
		}
		period = time.Duration(count) * 24 * time.Hour
	} else {
		parsed, err := time.ParseDuration(text)
		if err != nil {
			return 0, errors.New("agent retention is invalid, use off, hours such as 168h or days such as 7d")
		}
		period = parsed
	}
	if period < MinRetention || period > MaxRetention {
		return 0, errors.New("agent retention must be between 24h and 365d")
	}
	return period, nil
}

func Cleanup(ctx context.Context, app *core.App, org string, retention time.Duration) (int, error) {
	if retention < MinRetention {
		return 0, errors.New("agent retention must be at least 24h")
	}
	if !core.UUID.MatchString(org) {
		return 0, errors.New("organization is required")
	}
	removed := 0
	err := app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.agents_retire($1, $2::interval, $3)", app.Now(), strconv.FormatInt(int64(retention/time.Second), 10)+" seconds", sweepBatch).Scan(&removed)
	})
	return removed, err
}

func (a *api) sweep(ctx context.Context, org string) {
	if a.deps.Retention < MinRetention {
		return
	}
	now := a.app.Now().Unix()
	if last, found := a.swept.Load(org); found {
		if before := last.(int64); now >= before && now-before < int64(sweepEvery/time.Second) {
			return
		}
	}
	a.swept.Store(org, now)
	limited, cancel := context.WithTimeout(context.WithoutCancel(ctx), sweepTimeout)
	defer cancel()
	Cleanup(limited, a.app, org, a.deps.Retention)
}
