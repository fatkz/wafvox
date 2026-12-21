package agentcmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var protectionRun = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

const (
	KindProtection = "protection.probe"

	MaxProtectionItems = 80
	MaxProtectionBody  = 4096
	MaxProtectionPath  = 2048
	MaxProtectionQuery = 4096

	ProtectionNotRun = "not_run"

	maxProtectionType = 255

	protectionBudget  = 45 * time.Second
	protectionPause   = 50 * time.Millisecond
	protectionTimeout = 3 * time.Second
)

type ProtectionItem struct {
	N           int    `json:"n"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Query       string `json:"query"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Forward     bool   `json:"forward"`
}

type ProtectionOrder struct {
	Run   string           `json:"run"`
	Items []ProtectionItem `json:"items"`
}

type ProtectionOutcome struct {
	N            int              `json:"n"`
	Status       int              `json:"status"`
	Action       string           `json:"action"`
	Origin       string           `json:"origin"`
	Reason       string           `json:"reason"`
	Route        string           `json:"route"`
	Mode         string           `json:"mode"`
	WouldAction  string           `json:"would_action"`
	Forwarded    bool             `json:"forwarded"`
	OriginStatus int              `json:"origin_status"`
	MS           float64          `json:"ms"`
	Error        string           `json:"error"`
	Model        *ProtectionModel `json:"model,omitempty"`
}

type ProtectionModel struct {
	State      string  `json:"state"`
	Score      float64 `json:"score"`
	Field      string  `json:"field"`
	WouldBlock bool    `json:"would_block"`
	Blocked    bool    `json:"blocked"`
}

type ProtectionReport struct {
	Run           string              `json:"run"`
	PolicyVersion string              `json:"policy_version"`
	Forwarding    bool                `json:"forwarding"`
	ModelDecision string              `json:"model_decision,omitempty"`
	Items         []ProtectionOutcome `json:"items"`
}

type ProtectionState struct {
	PolicyVersion string
	Forwarding    bool
	ModelDecision string
}

type ProtectionRunner interface {
	Begin() (ProtectionState, bool)
	Item(ctx context.Context, item ProtectionItem, forwarding bool) ProtectionOutcome
}

type ProtectionLimits struct {
	Budget  time.Duration
	Pause   time.Duration
	Timeout time.Duration
}

func (e *Executor) Protect(runner ProtectionRunner, limits ProtectionLimits) {
	if limits.Budget <= 0 {
		limits.Budget = protectionBudget
	}
	if limits.Pause <= 0 {
		limits.Pause = protectionPause
	}
	if limits.Timeout <= 0 {
		limits.Timeout = protectionTimeout
	}
	e.protect, e.limits = runner, limits
}

func printable(text string, banned string) bool {
	for index := 0; index < len(text); index++ {
		if c := text[index]; c <= 0x20 || c >= 0x7f || strings.IndexByte(banned, c) >= 0 {
			return false
		}
	}
	return true
}

func (o ProtectionOrder) valid() bool {
	if !protectionRun.MatchString(o.Run) || len(o.Items) < 1 || len(o.Items) > MaxProtectionItems {
		return false
	}
	var seen [MaxProtectionItems]bool
	for _, item := range o.Items {
		if item.N < 0 || item.N >= MaxProtectionItems || seen[item.N] {
			return false
		}
		seen[item.N] = true
		reading := item.Method == http.MethodGet || item.Method == http.MethodHead
		switch {
		case !reading && item.Method != http.MethodPost && item.Method != http.MethodPut && item.Method != http.MethodPatch && item.Method != http.MethodDelete:
			return false
		case item.Forward && !reading:
			return false
		case len(item.Path) > MaxProtectionPath || !strings.HasPrefix(item.Path, "/") || !printable(item.Path, "?#"):
			return false
		case len(item.Query) > MaxProtectionQuery || strings.HasPrefix(item.Query, "?") || !printable(item.Query, "#"):
			return false
		case len(item.Body) > MaxProtectionBody || len(item.ContentType) > maxProtectionType:
			return false
		}
		for index := 0; index < len(item.ContentType); index++ {
			if c := item.ContentType[index]; c < 0x20 || c >= 0x7f {
				return false
			}
		}
	}
	return true
}

func (e *Executor) protection(ctx context.Context, payload json.RawMessage) (any, error) {
	if e.protect == nil {
		return nil, fail("PROBE_UNAVAILABLE")
	}
	var order ProtectionOrder
	if err := decode(payload, &order); err != nil {
		return nil, err
	}
	if !order.valid() {
		return nil, fail("PAYLOAD_INVALID")
	}
	if !e.probing.CompareAndSwap(false, true) {
		return nil, fail("PROBE_BUSY")
	}
	defer e.probing.Store(false)
	state, ready := e.protect.Begin()
	if !ready {
		return nil, fail("PROBE_UNAVAILABLE")
	}
	report := ProtectionReport{Run: order.Run, PolicyVersion: state.PolicyVersion, Forwarding: state.Forwarding, ModelDecision: state.ModelDecision, Items: make([]ProtectionOutcome, 0, len(order.Items))}
	end := time.Now().Add(e.limits.Budget)
	pause := time.NewTimer(0)
	defer pause.Stop()
	ran := 0
	for index, item := range order.Items {
		select {
		case <-ctx.Done():
		case <-pause.C:
		}
		left := time.Until(end)
		if ctx.Err() != nil || left <= 0 {
			for _, skipped := range order.Items[index:] {
				report.Items = append(report.Items, ProtectionOutcome{N: skipped.N, Error: ProtectionNotRun})
			}
			break
		}
		limited, cancel := context.WithTimeout(ctx, min(left, e.limits.Timeout))
		outcome := e.protect.Item(limited, item, state.Forwarding)
		cancel()
		outcome.N = item.N
		report.Items = append(report.Items, outcome)
		ran++
		pause.Reset(e.limits.Pause)
	}
	fmt.Fprintf(e.deps.Log, "protection probe finished, items run %d of %d, policy %s\n", ran, len(order.Items), state.PolicyVersion)
	return report, nil
}
