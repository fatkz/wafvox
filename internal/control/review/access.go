package review

import (
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/ai"
	"wafcore/internal/control/core"
)

const (
	defaultLimit  = 50
	maxLimit      = 200
	maxNoteLength = 250
)

var (
	sampleShape         = regexp.MustCompile(`^smp_[0-9A-HJKMNP-TV-Z]{26}$`)
	recommendationShape = regexp.MustCompile(`^rec_[0-9A-HJKMNP-TV-Z]{26}$`)
	usdShape            = regexp.MustCompile(`^[0-9]{1,7}(\.[0-9]{1,9})?$`)
	versionShape        = regexp.MustCompile(`[0-9]+(?:\.[0-9]+)*`)
)

func permitted(actor *core.Actor, permission string) bool {
	return actor.Can(permission)
}

func canRead(actor *core.Actor) bool {
	return permitted(actor, core.AuditRead)
}

func canView(actor *core.Actor) bool {
	return canRead(actor) || permitted(actor, core.PolicyWrite)
}

func canManage(actor *core.Actor) bool {
	return actor.Kind == "user" && (actor.Role == core.RoleOwner || actor.Role == core.RoleAdmin)
}

func canApprove(actor *core.Actor) bool {
	return permitted(actor, core.PolicyWrite)
}

func scope(actor *core.Actor, allowed func(*core.Actor) bool) (string, error) {
	if actor == nil || !core.UUID.MatchString(actor.OrgID) {
		return "", reject(http.StatusNotFound, "ORGANIZATION_UNKNOWN")
	}
	if !allowed(actor) {
		return "", reject(http.StatusForbidden, "PERMISSION_DENIED")
	}
	return actor.OrgID, nil
}

func actorID(actor *core.Actor) string {
	if actor.Kind == "api_key" {
		return actor.KeyID
	}
	return actor.UserID
}

func ParseUSD(text string) (int64, bool) {
	if !usdShape.MatchString(text) {
		return 0, false
	}
	whole, fraction, _ := strings.Cut(text, ".")
	var nano int64
	for _, digit := range whole + fraction + strings.Repeat("0", 9-len(fraction)) {
		nano = nano*10 + int64(digit-'0')
	}
	return nano, nano <= maxCapNanoUSD
}

func formatUSD(nano int64) string {
	return ai.FormatUSD(nano)
}

func stamp(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

func stampOptional(at time.Time) *string {
	if at.IsZero() {
		return nil
	}
	text := stamp(at)
	return &text
}

func textOptional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func plain(value string, longest int) (string, bool) {
	if !utf8.ValidString(value) {
		return "", false
	}
	text := strings.TrimSpace(value)
	if utf8.RuneCountInString(text) > longest || strings.ContainsFunc(text, unicode.IsControl) {
		return "", false
	}
	return text, true
}

func monthKey(at time.Time) string {
	return at.UTC().Format("2006-01")
}

func pageLimit(limit int) int {
	if limit < 1 {
		return defaultLimit
	}
	return min(limit, maxLimit)
}
