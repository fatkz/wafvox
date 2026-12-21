package sampler

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/aisample"
)

const (
	emailPlaceholder  = "[redacted:email]"
	numberPlaceholder = "[redacted:number]"
	placeholderRunes  = 24
)

var (
	reEmail      = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+`)
	reNumber     = regexp.MustCompile(`[0-9](?:[ -]?[0-9]){8,}`)
	reEmailTail  = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]*$`)
	reNumberTail = regexp.MustCompile(`[0-9](?:[ -]?[0-9]){3,}[ -]?$`)
	reMediaType  = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,40}/[a-z0-9][a-z0-9.+-]{0,60}$`)
	kinds        = map[string]string{"string": "string", "integer": "integer", "number": "number", "boolean": "boolean", "enum": "enum", "uuid": "uuid"}
)

func location(name string) string {
	switch name {
	case "query":
		return "query"
	case "body":
		return "body"
	}
	return "path"
}

func purpose(text string) string {
	if text == "" {
		return ""
	}
	text = cutRunes(strings.ToValidUTF8(text, "\uFFFD"), aisample.MaxPurposeRunes)
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.Clone(text))
}

func shapes(params []Param, chosen int) []rawShape {
	out := make([]rawShape, 0, min(len(params), shapeLimit))
	for index := range params {
		p := &params[index]
		kind, known := kinds[p.Type]
		if !known || !validLocation(p.Location) || !validName(p.Name) {
			continue
		}
		room := shapeLimit
		if index < chosen {
			room--
		}
		if len(out) >= room && index != chosen {
			continue
		}
		out = append(out, rawShape{name: strings.Clone(p.Name), location: location(p.Location), kind: kind, length: max(len(p.Value), p.Size)})
	}
	return out
}

func files(list []File) []aisample.FileShape {
	if len(list) == 0 {
		return nil
	}
	out := make([]aisample.FileShape, 0, min(len(list), aisample.MaxFiles))
	for index := range list {
		f := &list[index]
		if len(out) == aisample.MaxFiles {
			break
		}
		if !validName(f.Field) {
			continue
		}
		size := f.Size
		if size < 0 {
			size = 0
		}
		out = append(out, aisample.FileShape{Field: strings.Clone(f.Field), Extension: extension(f.Filename), DeclaredType: declared(f.DeclaredType), DetectedType: detect(f.Head), Size: size})
	}
	return out
}

func extension(filename string) string {
	dot := strings.LastIndexByte(filename, '.')
	if dot < 0 {
		return ""
	}
	tail := filename[dot+1:]
	if len(tail) == 0 || len(tail) > 8 {
		return ""
	}
	var lowered [8]byte
	for i := 0; i < len(tail); i++ {
		c := tail[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return ""
		}
		lowered[i] = c
	}
	return string(lowered[:len(tail)])
}

func declared(mediaType string) string {
	if cut := strings.IndexByte(mediaType, ';'); cut >= 0 {
		mediaType = mediaType[:cut]
	}
	mediaType = strings.TrimSpace(mediaType)
	if len(mediaType) == 0 || len(mediaType) > declaredTypeLimit {
		return ""
	}
	return strings.ToLower(strings.Clone(mediaType))
}

func detect(head []byte) string {
	if len(head) > HeadBytes {
		head = head[:HeadBytes:HeadBytes]
	}
	if len(head) == 0 {
		return ""
	}
	found := http.DetectContentType(head)
	if cut := strings.IndexByte(found, ';'); cut >= 0 {
		found = found[:cut]
	}
	if found != "application/octet-stream" {
		return found
	}
	switch {
	case len(head) >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F':
		return "application/x-elf"
	case len(head) >= 2 && head[0] == 'M' && head[1] == 'Z':
		return "application/x-msdownload"
	}
	return ""
}

func cutRunes(text string, limit int) string {
	count := 0
	for index := range text {
		if count == limit {
			return text[:index]
		}
		count++
	}
	return text
}

func pictures(text string) string {
	plain := true
	for _, r := range text {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			plain = false
			break
		}
	}
	if plain {
		return text
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t' || !unicode.IsControl(r):
			return r
		case r < 0x20:
			return 0x2400 + r
		case r == 0x7f:
			return 0x2421
		}
		return utf8.RuneError
	}, text)
}

func closePlaceholder(text string) string {
	open := strings.LastIndexByte(text, '[')
	if open < 0 || strings.IndexByte(text[open:], ']') >= 0 || len(text)-open > placeholderRunes {
		return text
	}
	for i := open + 1; i < len(text); i++ {
		c := text[i]
		if !(c >= 'a' && c <= 'z' || c == ':' || c == '-') {
			return text
		}
	}
	return text[:open]
}

func refine(text string, truncated bool) (string, int, bool) {
	return refineTo(text, truncated, aisample.MaxExcerptRunes)
}

func refineTo(text string, truncated bool, limit int) (string, int, bool) {
	if truncated {
		if size := utf8.RuneCountInString(text); size < limit {
			limit = size
		}
	}
	count := 0
	replace := func(re *regexp.Regexp, placeholder string) {
		text = re.ReplaceAllStringFunc(text, func(string) string {
			count++
			return placeholder
		})
	}
	replace(reEmail, emailPlaceholder)
	replace(reNumber, numberPlaceholder)
	cut := false
	if utf8.RuneCountInString(text) > limit {
		text, cut = cutRunes(text, limit), true
	}
	if truncated || cut {
		text = closePlaceholder(text)
		if span := reEmailTail.FindStringIndex(text); span != nil {
			text = text[:span[0]] + emailPlaceholder
			count++
		} else if span := reNumberTail.FindStringIndex(text); span != nil {
			text = text[:span[0]] + numberPlaceholder
			count++
		}
		if utf8.RuneCountInString(text) > limit {
			text = closePlaceholder(cutRunes(text, limit))
		}
	}
	return pictures(text), count, cut
}

func (s *Sampler) build(p *pending) (aisample.Sample, bool) {
	masked, err := s.masker.Load().Mask(p.field.Name, p.value)
	if err != nil {
		return aisample.Sample{}, false
	}
	excerpt, extra, cut := refine(masked.Text(), masked.Truncated())
	return s.assemble(p, excerpt, masked.Redactions()+extra, masked.Truncated() || cut)
}

func (s *Sampler) assemble(p *pending, excerpt string, redactions int, truncated bool) (aisample.Sample, bool) {
	sample := aisample.Sample{
		ID: s.newID(p.at), At: p.at, RouteID: p.routeID, PolicyVersion: p.policyVersion, Trigger: p.trigger,
		Field: p.field, Excerpt: excerpt, Redactions: redactions, Truncated: truncated,
		Outline: aisample.Outline{
			Method: p.method, Route: p.route, BodyKind: p.bodyKind, BodyBytes: p.bodyBytes,
			Params: make([]aisample.Shape, 0, min(len(p.shapes), aisample.MaxParams)), Files: p.files,
			Action: p.action, Reason: p.reason,
		},
	}
	placed := false
	for _, shape := range p.shapes {
		own := shape.name == p.field.Name && shape.location == p.field.Location
		room := aisample.MaxParams
		if !placed && !own {
			room--
		}
		if len(sample.Outline.Params) >= room || sensitive(shape.name) {
			continue
		}
		placed = placed || own
		sample.Outline.Params = append(sample.Outline.Params, aisample.Shape{Name: shape.name, Location: shape.location, Type: shape.kind, Length: shape.length})
	}
	for index := range sample.Outline.Files {
		if !reMediaType.MatchString(sample.Outline.Files[index].DeclaredType) {
			sample.Outline.Files[index].DeclaredType = ""
		}
	}
	if sample.Validate() != nil {
		return aisample.Sample{}, false
	}
	encoded, err := json.Marshal(sample)
	if err != nil || len(encoded) > aisample.MaxEncoded {
		return aisample.Sample{}, false
	}
	return sample, true
}
