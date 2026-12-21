package sampler

import (
	"errors"
	"unicode/utf8"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
)

const (
	InlineMaskRunes  = 8192
	InlineInputBytes = 16 << 10
	InlineOverlap    = 64

	InlineFieldLimit  = "field_limit"
	InlineInputLimit  = "input_limit"
	InlineWindowLimit = "window_limit"
	InlineUnusable    = "unusable"
	InlineRepeated    = "repeated"
	InlineNotReady    = "not_ready"

	inlineTailRunes    = 512
	inlineStep         = aisample.MaxExcerptRunes - InlineOverlap
	inlineVersionBytes = 64
)

type InlineField struct {
	Index    int
	Windows  int
	Sent     int
	Masked   bool
	Complete bool
	Reason   string
}

type Inlined struct {
	Samples  []aisample.Sample
	Fields   []InlineField
	Eligible int
}

type draft struct {
	staged     *pending
	text       string
	redactions int
	windows    int
	granted    int
	reason     string
}

func (s *Sampler) SetInlineMasker(masker *ai.Masker) error {
	if masker == nil {
		return errors.New("sampler needs a masker")
	}
	s.wide.Store(masker)
	return nil
}

func Reviewable(c *Candidate, limit int) ([]int, int) {
	var chosen []int
	total := 0
	for index := range c.Params {
		p := &c.Params[index]
		if !eligible(p) || sensitive(p.Name) {
			continue
		}
		total++
		if len(chosen) < limit {
			chosen = append(chosen, index)
		}
	}
	return chosen, total
}

func skipRunes(text string, count int) string {
	for index := range text {
		if count == 0 {
			return text[index:]
		}
		count--
	}
	return ""
}

func windowsOf(runes int) int {
	switch {
	case runes == 0:
		return 0
	case runes <= aisample.MaxExcerptRunes:
		return 1
	}
	return 1 + (runes-aisample.MaxExcerptRunes+inlineStep-1)/inlineStep
}

func (s *Sampler) draft(c *Candidate, index int, verb, kind string, room int) draft {
	masker := s.wide.Load()
	if masker == nil {
		return draft{reason: InlineNotReady}
	}
	raw := c.Params[index].Value
	cut := len(raw) > room
	if cut {
		end := room
		for back := 0; back < utf8.UTFMax && end > 0 && !utf8.RuneStart(raw[end]); back++ {
			end--
		}
		raw = raw[:end]
	}
	masked, err := masker.Mask(c.Params[index].Name, raw)
	switch {
	case errors.Is(err, ai.ErrFieldNotAllowed):
		return draft{reason: InlineNotReady}
	case err != nil:
		return draft{reason: InlineUnusable}
	}
	text, truncated := masked.Text(), masked.Truncated() || cut
	if cut {
		keep := utf8.RuneCountInString(text) - inlineTailRunes
		if keep < 0 {
			keep = 0
		}
		text = cutRunes(text, keep)
	}
	excerpt, extra, clipped := refineTo(text, truncated, InlineMaskRunes)
	out := draft{
		staged: s.stage(c, index, aisample.TriggerInline, verb, kind, ""),
		text:   excerpt, redactions: masked.Redactions() + extra,
		windows: windowsOf(utf8.RuneCountInString(excerpt)),
	}
	if len(out.staged.policyVersion) > inlineVersionBytes {
		out.staged.policyVersion = out.staged.policyVersion[:inlineVersionBytes]
	}
	switch {
	case cut:
		out.reason = InlineInputLimit
	case truncated || clipped:
		out.reason = InlineWindowLimit
	case c.Params[index].Repeated:
		out.reason = InlineRepeated
	}
	return out
}

func share(drafts []draft, room int) int {
	for spare := true; spare && room > 0; {
		spare = false
		for position := range drafts {
			if item := &drafts[position]; room > 0 && item.granted > 0 && item.granted < item.windows {
				item.granted++
				room--
				spare = true
			}
		}
	}
	return room
}

func (s *Sampler) Inline(c *Candidate, fields, samples int) Inlined {
	out := Inlined{}
	for _, automatic := range []bool{false, true} {
		for index := range c.Params {
			if p := &c.Params[index]; p.Automatic == automatic && eligible(p) && !sensitive(p.Name) {
				out.Fields = append(out.Fields, InlineField{Index: index, Reason: InlineFieldLimit})
			}
		}
	}
	out.Eligible = len(out.Fields)
	chosen := min(max(fields, 0), len(out.Fields))
	verb := method(c.Method)
	kind, known := bodyKind(c.BodyKind)
	if verb == "" || !known || c.BodyBytes < 0 || samples < 1 {
		for position := range chosen {
			out.Fields[position].Reason = InlineUnusable
		}
		return out
	}
	drafts := make([]draft, chosen)
	room, input := samples, InlineInputBytes
	automatic := func(position int) bool { return c.Params[out.Fields[position].Index].Automatic }
	for position := range drafts {
		built := s.draft(c, out.Fields[position].Index, verb, kind, input)
		out.Fields[position].Windows, out.Fields[position].Masked = built.windows, built.redactions > 0
		if automatic(position) {
			if built.staged != nil && built.reason != InlineInputLimit && built.reason != InlineWindowLimit && built.windows > 0 && built.windows <= room {
				input -= min(len(c.Params[out.Fields[position].Index].Value), input)
				built.granted = built.windows
				room -= built.windows
			} else if built.windows > room && (built.reason == "" || built.reason == InlineRepeated) {
				built.reason = InlineWindowLimit
			}
			drafts[position] = built
			continue
		}
		if built.staged != nil {
			input -= min(len(c.Params[out.Fields[position].Index].Value), input)
		}
		if built.windows > 0 && room > 0 {
			built.granted = 1
			room--
		}
		drafts[position] = built
		if position+1 == len(drafts) || automatic(position+1) {
			room = share(drafts[:position+1], room)
		}
	}
	out.Samples = make([]aisample.Sample, 0, samples-room)
	for position := range drafts {
		item, field := &drafts[position], &out.Fields[position]
		field.Reason = item.reason
		for window := range item.granted {
			excerpt := cutRunes(skipRunes(item.text, window*inlineStep), aisample.MaxExcerptRunes)
			sample, ok := s.assemble(item.staged, excerpt, item.redactions, item.reason == InlineInputLimit || item.reason == InlineWindowLimit || item.windows > 1)
			if !ok {
				break
			}
			out.Samples = append(out.Samples, sample)
			field.Sent++
		}
		switch {
		case field.Reason == InlineNotReady || field.Reason == InlineUnusable:
		case field.Sent < item.granted:
			field.Reason = InlineUnusable
		case field.Sent < item.windows:
			if field.Reason == "" || field.Reason == InlineRepeated {
				field.Reason = InlineWindowLimit
			}
		case item.windows == 0 && field.Reason == "":
			field.Reason = InlineUnusable
		}
		field.Complete = field.Reason == ""
	}
	return out
}
