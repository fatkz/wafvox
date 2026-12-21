package aisample

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	TriggerUncertain = "uncertain"
	TriggerRandom    = "random"
	TriggerInline    = "inline"

	MaxExcerptRunes = 512
	MaxPurposeRunes = 200
	MaxParams       = 24
	MaxFiles        = 4
	MaxEncoded      = 8192
	MaxBatch        = 32
	MaxPerMinute    = 6000
	MaxQueue        = 4096
)

type Shape struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Type     string `json:"type"`
	Length   int    `json:"length"`
}

type Field struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Type     string `json:"type"`
	Length   int    `json:"length"`
	Purpose  string `json:"purpose,omitempty"`
}

type FileShape struct {
	Field        string `json:"field"`
	Extension    string `json:"extension"`
	DeclaredType string `json:"declared_type"`
	DetectedType string `json:"detected_type"`
	Size         int64  `json:"size"`
}

type Outline struct {
	Method    string      `json:"method"`
	Route     string      `json:"route"`
	BodyKind  string      `json:"body_kind,omitempty"`
	BodyBytes int         `json:"body_size,omitempty"`
	Params    []Shape     `json:"params"`
	Files     []FileShape `json:"files,omitempty"`
	Action    string      `json:"action"`
	Reason    string      `json:"reason"`
}

type Sample struct {
	ID            string    `json:"id"`
	At            time.Time `json:"at"`
	RouteID       string    `json:"route_id"`
	PolicyVersion string    `json:"policy_version"`
	Trigger       string    `json:"trigger"`
	Field         Field     `json:"field"`
	Excerpt       string    `json:"excerpt"`
	Redactions    int       `json:"redactions"`
	Truncated     bool      `json:"truncated"`
	Outline       Outline   `json:"outline"`
}

type Sampling struct {
	Enabled             bool `json:"enabled"`
	RandomPerMillion    int  `json:"random_per_million"`
	UncertainPerMillion int  `json:"uncertain_per_million"`
	PerMinute           int  `json:"per_minute"`
	Queue               int  `json:"queue"`
}

var (
	sampleID  = regexp.MustCompile(`^smp_[0-9A-HJKMNP-TV-Z]{26}$`)
	slug      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	name      = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,64}$`)
	code      = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	extension = regexp.MustCompile(`^[a-z0-9]{0,8}$`)
	mediaType = regexp.MustCompile(`^([a-z0-9][a-z0-9.+-]{0,40}/[a-z0-9][a-z0-9.+-]{0,60})?$`)
	path      = regexp.MustCompile(`^/[A-Za-z0-9._~{}/-]{0,255}$`)
)

var (
	locations = map[string]bool{"query": true, "path": true, "body": true}
	kinds     = map[string]bool{"string": true, "integer": true, "number": true, "boolean": true, "enum": true, "uuid": true}
	methods   = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}
	bodies    = map[string]bool{"": true, "json": true, "form": true, "multipart": true}
	actions   = map[string]bool{"allow": true, "block": true}
	sensitive = []string{"password", "passwd", "secret", "token", "apikey", "api_key", "api-key", "authorization", "cookie", "session", "credential", "card", "cvv", "iban", "ssn"}
)

func Sensitive(field string) bool {
	lowered := strings.ToLower(field)
	for _, word := range sensitive {
		if strings.Contains(lowered, word) {
			return true
		}
	}
	return false
}

func printable(text string, limit int) bool {
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) > limit {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return false
		}
	}
	return true
}

func (s Shape) valid() bool {
	return name.MatchString(s.Name) && !Sensitive(s.Name) && locations[s.Location] && (kinds[s.Type] || s.Type == "file") && s.Length >= 0
}

func (s Sample) Validate() error {
	switch {
	case !sampleID.MatchString(s.ID):
		return errors.New("sample id is invalid")
	case s.At.IsZero():
		return errors.New("sample time is missing")
	case !slug.MatchString(s.RouteID) || !slug.MatchString(s.PolicyVersion):
		return errors.New("sample route or policy version is invalid")
	case s.Trigger != TriggerUncertain && s.Trigger != TriggerRandom && s.Trigger != TriggerInline:
		return errors.New("sample trigger is unknown")
	case !(Shape{Name: s.Field.Name, Location: s.Field.Location, Type: s.Field.Type, Length: s.Field.Length}).valid() || s.Field.Type == "file":
		return errors.New("sample field is invalid")
	case !printable(s.Field.Purpose, MaxPurposeRunes):
		return errors.New("sample field purpose is invalid")
	case !printable(s.Excerpt, MaxExcerptRunes) || s.Redactions < 0:
		return errors.New("sample excerpt is invalid")
	}
	outline := s.Outline
	if !methods[outline.Method] || !path.MatchString(outline.Route) || !bodies[outline.BodyKind] || outline.BodyBytes < 0 || !actions[outline.Action] || !code.MatchString(outline.Reason) {
		return errors.New("sample outline is invalid")
	}
	if len(outline.Params) > MaxParams || len(outline.Files) > MaxFiles {
		return errors.New("sample outline is too large")
	}
	for _, shape := range outline.Params {
		if !shape.valid() {
			return errors.New("sample outline parameter is invalid")
		}
	}
	for _, file := range outline.Files {
		if !name.MatchString(file.Field) || !extension.MatchString(file.Extension) || !mediaType.MatchString(file.DeclaredType) || !mediaType.MatchString(file.DetectedType) || file.Size < 0 {
			return errors.New("sample outline file is invalid")
		}
	}
	return nil
}

func (s Sampling) Active() bool {
	return s.Enabled && s.PerMinute > 0 && s.Queue > 0 && (s.RandomPerMillion > 0 || s.UncertainPerMillion > 0)
}

func (s Sampling) Validate() error {
	if s.RandomPerMillion < 0 || s.RandomPerMillion > 1_000_000 || s.UncertainPerMillion < 0 || s.UncertainPerMillion > 1_000_000 {
		return errors.New("sampling share must be between 0 and 1000000 per million")
	}
	if s.PerMinute < 0 || s.PerMinute > MaxPerMinute || s.Queue < 0 || s.Queue > MaxQueue {
		return errors.New("sampling limits are out of range")
	}
	if s.Enabled && (s.PerMinute == 0 || s.Queue == 0) {
		return errors.New("enabled sampling needs a per-minute limit and a queue size")
	}
	return nil
}
