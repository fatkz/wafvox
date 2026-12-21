package local

import (
	"context"
	_ "embed"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"wafcore/internal/ai"
)

const (
	ProviderName = "local"
	ModelName    = "local-rules-0"
)

type Provider struct{}

func New() *Provider {
	return &Provider{}
}

//go:embed locale/turkish_terms.json
var localeTermsJSON []byte

type localeTermSet struct {
	RangeJoiners []string `json:"range_joiners"`
	Maximum      []string `json:"maximum"`
	Minimum      []string `json:"minimum"`
	Vague        []string `json:"vague"`
	Body         []string `json:"body"`
	Header       []string `json:"header"`
	Path         []string `json:"path"`
	Required     []string `json:"required"`
	NotRequired  []string `json:"not_required"`
	Multi        []string `json:"multi"`
	Integer      []string `json:"integer"`
	Number       []string `json:"number"`
	Boolean      []string `json:"boolean"`
}

var localeTerms = func() localeTermSet {
	var terms localeTermSet
	if err := json.Unmarshal(localeTermsJSON, &terms); err != nil {
		panic(err)
	}
	return terms
}()

func alternation(terms []string, patterns ...string) string {
	parts := make([]string, 0, len(terms)+len(patterns))
	for _, term := range terms {
		parts = append(parts, regexp.QuoteMeta(term))
	}
	return strings.Join(append(parts, patterns...), "|")
}

func terms(base []string, extra ...string) []string {
	return append(append([]string{}, base...), extra...)
}

var (
	bodyTerms        = terms(localeTerms.Body, "json", "body")
	headerTerms      = terms(localeTerms.Header, "header")
	pathTerms        = terms(localeTerms.Path, "path param")
	requiredTerms    = terms(localeTerms.Required, "required", "mandatory")
	notRequiredTerms = terms(localeTerms.NotRequired, "not required")
	multiTerms       = terms(localeTerms.Multi, "multiple", "repeat")
	integerTerms     = terms(localeTerms.Integer, "integer")
	numberTerms      = terms(localeTerms.Number, "decimal", "float", "number")
	booleanTerms     = terms(localeTerms.Boolean, "boolean", "bool")
)

var (
	reClause     = regexp.MustCompile(`[.;\n]+`)
	reIdentifier = regexp.MustCompile("[`'\"]([A-Za-z_][A-Za-z0-9_.\\-\\[\\]]{0,63})[`'\"]")
	reRange      = regexp.MustCompile(`(\d+)\s*(?:-|–|` + alternation(localeTerms.RangeJoiners, `and`, `to`) + `)\s*(\d+)`)
	reMaximum    = regexp.MustCompile(`(?i)(?:` + alternation(localeTerms.Maximum, `max(?:imum)?`, `at most`, `up to`) + `)\s*(\d+)`)
	reMinimum    = regexp.MustCompile(`(?i)(?:` + alternation(localeTerms.Minimum, `min(?:imum)?`, `at least`) + `)\s*(\d+)`)
	reVague      = regexp.MustCompile(`(?i)\b(` + alternation(localeTerms.Vague, `short`, `long`, `reasonable`, `some`, `appropriate`, `etc`) + `)\b`)
	signatures   = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<\s*script|javascript:|on(?:error|load|click)\s*=|<\s*(?:img|svg|iframe)\b`),
		regexp.MustCompile(`(?i)\bunion\b.+\bselect\b|'\s*or\s+'?\d|--\s*$|;\s*drop\s+table|\bsleep\s*\(|\bwaitfor\s+delay\b`),
		regexp.MustCompile(`(?i)(?:;|\||&&|\$\(|` + "`" + `)\s*(?:cat|ls|id|whoami|curl|wget|nc|bash|sh|ping)\b`),
		regexp.MustCompile(`(?i)\.\./|\.\.\\|%2e%2e|/etc/passwd|\\windows\\`),
		regexp.MustCompile(`(?i)\[ip:(?:loopback|link-local|private|unspecified)\]|\b(?:file|gopher|dict)://|\blocalhost\b|metadata\.google`),
		regexp.MustCompile(`(?i)<!\s*(?:doctype|entity)\b|\bSYSTEM\s+["']`),
		regexp.MustCompile(`(?i)\.(?:php\d?|phtml|jsp|aspx?|exe|sh|bat)(?:\.|%00|$)`),
	}
)

func keyword(clause string, words ...string) bool {
	lower := strings.ToLower(clause)
	for _, word := range words {
		if strings.Contains(lower, word) {
			return true
		}
	}
	return false
}

func defaultLocation(method, clause string) ai.Location {
	switch {
	case keyword(clause, bodyTerms...):
		return ai.LocationJSON
	case keyword(clause, headerTerms...):
		return ai.LocationHeader
	case keyword(clause, pathTerms...):
		return ai.LocationPath
	case keyword(clause, "form"):
		return ai.LocationForm
	case method == "GET" || method == "DELETE":
		return ai.LocationQuery
	default:
		return ai.LocationForm
	}
}

func atoi(text string) int {
	value, err := strconv.Atoi(text)
	if err != nil {
		return 0
	}
	return value
}

func (p *Provider) Draft(ctx context.Context, req ai.DraftRequest) (ai.DraftResult, error) {
	if err := ctx.Err(); err != nil {
		return ai.DraftResult{}, err
	}
	if err := ai.ValidateDraftRequest(req); err != nil {
		return ai.DraftResult{}, err
	}
	draft := ai.PolicyDraft{Parameters: []ai.ParameterDraft{}, Ambiguities: []string{}}
	seen := map[string]struct{}{}
	for _, clause := range reClause.Split(req.Description, -1) {
		if vague := reVague.FindString(clause); vague != "" && len(draft.Ambiguities) < ai.MaxDraftAmbiguities {
			draft.Ambiguities = append(draft.Ambiguities, "vague wording: "+strings.ToLower(vague))
		}
		match := reIdentifier.FindStringSubmatch(clause)
		if match == nil || len(draft.Parameters) >= ai.MaxDraftParameters {
			continue
		}
		param := ai.ParameterDraft{
			Name:             match[1],
			Location:         defaultLocation(req.Method, clause),
			Type:             ai.TypeString,
			Required:         keyword(clause, requiredTerms...) && !keyword(clause, notRequiredTerms...),
			Multi:            keyword(clause, multiTerms...),
			ForbiddenContent: []ai.ContentClass{},
			PositiveExamples: []string{},
			NegativeExamples: []string{},
		}
		key := string(param.Location) + "\x00" + param.Name
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		switch {
		case keyword(clause, integerTerms...):
			param.Type = ai.TypeInteger
		case keyword(clause, numberTerms...):
			param.Type = ai.TypeNumber
		case keyword(clause, booleanTerms...):
			param.Type = ai.TypeBoolean
		}
		low, high, hasLow, hasHigh := 0, 0, false, false
		if bounds := reRange.FindStringSubmatch(clause); bounds != nil {
			low, high, hasLow, hasHigh = atoi(bounds[1]), atoi(bounds[2]), true, true
		}
		if bound := reMaximum.FindStringSubmatch(clause); bound != nil {
			high, hasHigh = atoi(bound[1]), true
		}
		if bound := reMinimum.FindStringSubmatch(clause); bound != nil {
			low, hasLow = atoi(bound[1]), true
		}
		if hasLow && hasHigh && low > high {
			hasLow, hasHigh = false, false
		}
		switch param.Type {
		case ai.TypeString:
			param.ForbiddenContent = []ai.ContentClass{ai.ContentXSS, ai.ContentSQLInjection, ai.ContentControlChars}
			if hasLow {
				param.MinLength = &low
			}
			if hasHigh {
				param.MaxLength = &high
			}
		case ai.TypeInteger, ai.TypeNumber:
			if hasLow {
				value := float64(low)
				param.MinNumber = &value
			}
			if hasHigh {
				value := float64(high)
				param.MaxNumber = &value
			}
		}
		draft.Parameters = append(draft.Parameters, param)
	}
	if len(draft.Parameters) == 0 {
		draft.Ambiguities = append([]string{"local provider could not extract parameters from the description"}, draft.Ambiguities...)
		if len(draft.Ambiguities) > ai.MaxDraftAmbiguities {
			draft.Ambiguities = draft.Ambiguities[:ai.MaxDraftAmbiguities]
		}
	}
	if err := draft.Validate(); err != nil {
		return ai.DraftResult{}, err
	}
	return ai.DraftResult{Draft: draft, Usage: ai.Usage{Provider: ProviderName, Model: ModelName, Attempts: 1}}, nil
}

func score(field ai.FieldContext, text string) float64 {
	trimmed := strings.TrimSpace(text)
	switch field.Type {
	case ai.TypeInteger:
		if _, err := strconv.ParseInt(trimmed, 10, 64); err != nil {
			return 0.95
		}
		return 0.02
	case ai.TypeNumber:
		if _, err := strconv.ParseFloat(trimmed, 64); err != nil {
			return 0.95
		}
		return 0.02
	case ai.TypeBoolean:
		if trimmed != "true" && trimmed != "false" {
			return 0.95
		}
		return 0.02
	}
	for _, signature := range signatures {
		if signature.MatchString(text) {
			return 0.9
		}
	}
	return 0.05
}

func (p *Provider) Classify(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
	if err := ctx.Err(); err != nil {
		return ai.Classification{}, err
	}
	if err := ai.ValidateClassifyRequest(req); err != nil {
		return ai.Classification{}, err
	}
	value := score(req.Field, req.Value.Text())
	scores := make(map[string]float64, len(req.Questions))
	for _, question := range req.Questions {
		scores[question.Name] = value
	}
	return ai.Classification{Scores: scores, Usage: ai.Usage{Provider: ProviderName, Model: ModelName, Attempts: 1}}, nil
}
