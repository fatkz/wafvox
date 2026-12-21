package unseenshape

import (
	"math"
	"regexp"
	"strings"

	"wafcore/internal/ai"
)

const (
	MaxSegments       = 32
	MaxSegment        = 64
	MaxPath           = 2048
	maxText           = 2048
	maskField         = "unseen"
	minMixedSegment   = 8
	minTokenSegment   = 12
	minEntropySegment = 16
	minCheckedRun     = 8
	maxConsonantRun   = 5
	minVowelShare     = 0.25
	tokenEntropy      = 3.6
)

var (
	Placeholders = map[string]bool{"{int}": true, "{uuid}": true, "{email}": true, "{token}": true, "{str}": true}

	uuidShape    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	literalShape = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	hexShape     = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	digitRun     = regexp.MustCompile(`[0-9]{4,}`)
	digits       = regexp.MustCompile(`^[0-9]{1,18}$`)
	letter       = regexp.MustCompile(`[A-Za-z]`)
	digit        = regexp.MustCompile(`[0-9]`)
	plainWords   = regexp.MustCompile(`^[a-z]+([._~-][a-z]+)*$`)
	camelName    = regexp.MustCompile(`^[a-z]+([A-Z][a-z]{2,})+$`)
	wordShape    = regexp.MustCompile(`^[a-z][a-z_-]{0,15}$`)
	nameShape    = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,64}$`)
	separators   = regexp.MustCompile(`[._~-]`)
	brackets     = strings.NewReplacer("[", "", "]", "")
)

type Classifier struct {
	masker *ai.Masker
}

func New() *Classifier {
	masker, _ := ai.NewMasker(ai.MaskConfig{AllowedFields: []string{maskField}, MaxRunes: maxText})
	return &Classifier{masker: masker}
}

func (c *Classifier) Redacted(text string) (string, bool) {
	masked, err := c.masker.Mask(maskField, text)
	if err != nil {
		return "", true
	}
	return masked.Text(), masked.Redactions() > 0
}

func entropy(text string) float64 {
	counts := map[rune]int{}
	for _, r := range text {
		counts[r]++
	}
	total := float64(len(text))
	bits := 0.0
	for _, count := range counts {
		share := float64(count) / total
		bits -= share * math.Log2(share)
	}
	return bits
}

func random(run string) bool {
	if len(run) < minCheckedRun {
		return false
	}
	vowels, consonants, longest := 0, 0, 0
	for _, r := range run {
		if strings.ContainsRune("aeiouy", r) {
			vowels++
			consonants = 0
			continue
		}
		consonants++
		longest = max(longest, consonants)
	}
	if longest >= maxConsonantRun {
		return true
	}
	if len(run) >= minTokenSegment && float64(vowels)/float64(len(run)) < minVowelShare {
		return true
	}
	return len(run) >= minEntropySegment && entropy(run) >= tokenEntropy
}

func (c *Classifier) Segment(part string) string {
	switch {
	case Placeholders[part]:
		return part
	case len(part) > MaxSegment || part == "." || part == ".." || !literalShape.MatchString(part):
		if strings.Contains(part, "@") || strings.Contains(part, "%40") {
			return "{email}"
		}
		return "{str}"
	case digits.MatchString(part):
		return "{int}"
	case uuidShape.MatchString(part):
		return "{uuid}"
	case hexShape.MatchString(part):
		return "{token}"
	}
	if text, hidden := c.Redacted(part); hidden {
		if strings.Contains(text, "[redacted:email]") {
			return "{email}"
		}
		return "{token}"
	}
	if digitRun.MatchString(part) {
		return "{str}"
	}
	if len(part) >= minMixedSegment && letter.MatchString(part) && digit.MatchString(part) {
		return "{token}"
	}
	camel := camelName.MatchString(part)
	if len(part) >= minTokenSegment && !plainWords.MatchString(part) && !camel {
		return "{token}"
	}
	for _, run := range separators.Split(strings.ToLower(part), -1) {
		if plainWords.MatchString(run) && random(run) {
			return "{token}"
		}
	}
	return part
}

func (c *Classifier) Template(raw string) (string, bool) {
	if len(raw) > MaxPath {
		return "", false
	}
	var out strings.Builder
	count := 0
	for part := range strings.SplitSeq(raw, "/") {
		if part == "" {
			continue
		}
		count++
		if count > MaxSegments {
			return "", false
		}
		out.WriteByte('/')
		out.WriteString(c.Segment(part))
	}
	if count == 0 {
		return "/", true
	}
	return out.String(), true
}

func (c *Classifier) Name(name string) bool {
	if !nameShape.MatchString(name) {
		return false
	}
	bare := brackets.Replace(name)
	return bare != "" && c.Segment(bare) == bare
}

func (c *Classifier) Word(value string) bool {
	return wordShape.MatchString(value) && c.Segment(value) == value
}
