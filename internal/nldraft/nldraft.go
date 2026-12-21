package nldraft

import (
	"slices"
	"strings"
	"unicode/utf8"

	"wafcore/internal/policy"
)

const MaxInput = 4000

type Finding struct {
	Text   string `json:"text"`
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Kind   string `json:"kind"`
	Target string `json:"target,omitempty"`
	Detail string `json:"detail"`
}

type Draft struct {
	Language    string         `json:"language"`
	Method      string         `json:"method,omitempty"`
	Path        string         `json:"path,omitempty"`
	Purpose     string         `json:"purpose,omitempty"`
	Query       []policy.Param `json:"query"`
	PathParams  []policy.Param `json:"path_params"`
	Body        []policy.Param `json:"body"`
	Response    []string       `json:"response"`
	Understood  []Finding      `json:"understood"`
	Unsupported []Finding      `json:"unsupported"`
}

const (
	eAtom = iota
	eFields
	eLoc
	eBack
	eFwd
	eConn
	eUnknown
)

type elem struct {
	kind  int
	from  int
	to    int
	atom  atom
	names []string
	bare  bool
	loc   int
	join  bool
	soft  bool
}

func empty(l *language) Draft {
	return Draft{Language: l.code, Query: []policy.Param{}, PathParams: []policy.Param{}, Body: []policy.Param{}, Response: []string{}, Understood: []Finding{}, Unsupported: []Finding{}}
}

func refused(l *language, kind, detail string) Draft {
	draft := empty(l)
	draft.Unsupported = append(draft.Unsupported, Finding{Kind: kind, Detail: detail})
	return draft
}

func Parse(text string) Draft {
	if len(text) > MaxInput {
		return refused(languages[0], "input_too_long", languages[0].text("input_too_long", MaxInput))
	}
	if !utf8.ValidString(text) {
		return refused(languages[0], "invalid_utf8", languages[0].text("invalid_utf8"))
	}
	lang := detect(text)
	st := &state{text: text, lang: lang, draft: empty(lang), fields: map[string]*field{}, clean: true}
	sentences := lang.lex(text)
	parsed := make([][]elem, len(sentences))
	declared := false
	for i, s := range sentences {
		parsed[i] = lang.elements(s.toks)
		lead, explicit := lang.purposeLead(s.toks, parsed[i])
		for _, e := range parsed[i] {
			if explicit && e.from >= lead {
				break
			}
			if !declared && e.kind == eAtom && e.atom.kind == "method_path" {
				declared = st.declare(e.atom)
			}
		}
	}
	for i, s := range sentences {
		st.sentence(s, parsed[i])
	}
	return st.finish()
}

func (l *language) candidate(t token) bool {
	for _, word := range []string{t.lo, t.alt} {
		if l.lexicon[word] || l.stop[word] || l.foreign[word] {
			return false
		}
	}
	return t.kind == tWord && t.ident
}

func (l *language) elements(ts []token) []elem {
	m := matcher{ts: ts, lang: l}
	var els []elem
	i := 0
	for i < len(ts) {
		if atoms, next := m.atoms(i); next > i {
			for _, a := range atoms {
				els = append(els, elem{kind: eAtom, from: a.from, to: a.to, atom: a})
			}
			i = next
			continue
		}
		if loc, next := m.location(i); next > i {
			els = append(els, elem{kind: eLoc, from: i, to: next, loc: loc})
			i = next
			continue
		}
		t := ts[i]
		e := elem{kind: eUnknown, from: i, to: i + 1}
		switch {
		case t.kind == tComma:
			e.kind, e.join = eConn, true
		case t.kind == tWord && m.any(i, l.sets["connectors"]) == i+1:
			e.kind, e.join = eConn, m.any(i, l.sets["list_joiners"]) == i+1
		case t.kind == tWord && m.any(i, l.sets["soft_joiners"]) == i+1:
			e.kind, e.join, e.soft = eConn, true, true
		case t.kind == tWord && m.any(i, l.sets["fill_back"]) == i+1:
			e.kind = eBack
		case t.kind == tWord && m.any(i, l.sets["fill_forward"]) == i+1:
			e.kind = eFwd
		case t.kind == tQuote && t.ident:
			e.kind, e.names = eFields, []string{t.base}
		case l.candidate(t):
			e.kind, e.names, e.bare = eFields, []string{t.base}, true
		case (t.kind == tColon || t.kind == tDash) && len(els) > 0 && (els[len(els)-1].kind == eFields || els[len(els)-1].kind == eLoc):
			e.kind = eFwd
		}
		els = append(els, e)
		i++
	}
	return merge(els)
}

func merge(els []elem) []elem {
	out := make([]elem, 0, len(els))
	i := 0
	for i < len(els) {
		e := els[i]
		i++
		if e.kind != eFields {
			if e.kind == eConn && e.soft {
				e.kind = eUnknown
			}
			out = append(out, e)
			continue
		}
		for {
			for i < len(els) && els[i].kind == eFwd {
				e.to = els[i].to
				i++
			}
			j := i
			for j < len(els) && els[j].kind == eConn && els[j].join {
				j++
			}
			if j == i || j-i > 2 || j >= len(els) || els[j].kind != eFields {
				break
			}
			next := els[j]
			if !slices.Contains(e.names, next.names[0]) {
				e.names = append(e.names, next.names[0])
			}
			e.bare = e.bare || next.bare
			e.to = next.to
			i = j + 1
		}
		out = append(out, e)
	}
	return out
}

func parametric(e elem) bool {
	return e.kind == eAtom && e.atom.kind != "method_path" && e.atom.kind != "response_fields"
}

func (l *language) purposeLead(ts []token, els []elem) (int, bool) {
	lead := 0
	if els[0].kind == eAtom && els[0].atom.kind == "method_path" {
		lead = els[0].to
	}
	return lead, lead+2 < len(ts) && ts[lead].kind == tWord && matcher{ts: ts, lang: l}.any(lead, l.sets["purpose_heads"]) == lead+1 && ts[lead+1].kind == tColon
}

func (st *state) known(e elem) bool {
	for _, name := range e.names {
		if _, ok := st.fields[name]; !ok {
			return false
		}
	}
	return true
}

func (st *state) structure(ts []token, els []elem) (string, string) {
	var unknown []string
	hint, foreign, decimal := false, false, false
	atoms, lists, locs := 0, 0, 0
	for _, e := range els {
		switch e.kind {
		case eAtom:
			atoms++
		case eFields:
			lists++
		case eLoc:
			locs++
		case eUnknown:
			t := ts[e.from]
			hint = hint || t.kind == tWord && t.ident
			foreign = foreign || t.kind == tWord && (st.lang.foreign[t.lo] || st.lang.foreign[t.alt])
			decimal = decimal || t.kind == tNum && !t.numOK
			if len(unknown) < 3 {
				unknown = append(unknown, st.lang.text("quote", st.text[t.start:t.end]))
			}
		}
	}
	switch {
	case foreign:
		return "unknown_clause", st.lang.text("foreign_words")
	case decimal:
		return "unknown_clause", st.lang.text("decimal_bound")
	case len(unknown) > 0 && hint:
		return "unknown_clause", st.lang.text("unknown_with_hint", strings.Join(unknown, ", "))
	case len(unknown) > 0:
		return "unknown_clause", st.lang.text("unknown_plain", strings.Join(unknown, ", "))
	case atoms == 0 && locs > 0 && lists == 0:
		return "", ""
	case atoms == 0:
		return "unknown_clause", st.lang.text("no_constraint")
	}
	open, since, before := false, false, eConn
	for i, e := range els {
		switch e.kind {
		case eAtom:
			if !parametric(e) {
				before = eConn
				continue
			}
			open, since = false, true
		case eFields:
			if open {
				return "ambiguous_target", st.lang.text("adjacent_names")
			}
			if e.bare && !st.known(e) && since && before != eConn && before != eLoc {
				return "ambiguous_target", st.lang.text("new_name_unseparated", strings.Join(e.names, ", "))
			}
			open = true
		case eLoc:
			if !slices.ContainsFunc(els[i+1:], parametric) {
				return "unknown_clause", st.lang.text("location_without_constraint")
			}
		}
		if e.kind != eFwd && e.kind != eBack {
			before = e.kind
		}
	}
	if open {
		return "ambiguous_target", st.lang.text("name_without_constraint")
	}
	return "", ""
}

func (st *state) carry(els []elem) {
	var lists []elem
	leading, trusted, started := false, false, false
	for _, e := range els {
		if e.kind == eFields {
			leading = leading || !started
			trusted = trusted || !e.bare || st.known(e)
			lists = append(lists, e)
		}
		if e.kind != eLoc && e.kind != eFwd {
			started = true
		}
	}
	switch {
	case len(lists) == 0:
	case len(lists) == 1 && (leading || trusted):
		st.cur = &target{names: lists[0].names, loc: st.loc}
	case leading || trusted:
		st.cur = nil
	}
}

func (st *state) reject(s sentence, els []elem, kind, detail string) {
	ts := s.toks
	start := -1
	flush := func(to int) {
		if start < 0 {
			return
		}
		end := ts[to-1].end
		if to == len(ts) {
			end = s.end
		}
		st.unsupported(ts[start].start, end, kind, "", detail)
		start = -1
	}
	for _, e := range els {
		if e.kind == eAtom && e.atom.kind == "method_path" {
			flush(e.from)
			end := ts[e.to-1].end
			if e.to == len(ts) {
				end = s.end
			}
			st.route(e.atom, ts[e.from].start, end)
			continue
		}
		if start < 0 {
			start = e.from
		}
	}
	flush(len(ts))
	st.clean = false
}

func (st *state) describes(ts []token, from int) bool {
	if !st.clean || st.draft.Purpose != "" || len(ts)-from < 2 {
		return false
	}
	neutral := func(t token) bool {
		for _, p := range st.lang.sets["purpose_neutral"] {
			if len(p) == 1 && t.in(p[0]) {
				return true
			}
		}
		return false
	}
	for _, t := range ts[from:] {
		if t.kind == tComma {
			continue
		}
		if t.kind != tWord || !st.lang.candidate(token{kind: tWord, lo: t.lo, alt: t.alt, ident: true}) && !neutral(t) {
			return false
		}
		if _, ok := st.fields[t.base]; ok {
			return false
		}
		for _, stem := range st.lang.blockedStems {
			if strings.HasPrefix(t.alt, stem) || strings.HasPrefix(t.lo, stem) {
				return false
			}
		}
	}
	last := ts[len(ts)-1]
	if last.kind != tWord {
		return false
	}
	for _, ending := range st.lang.endings {
		if strings.HasSuffix(last.alt, ending) {
			return true
		}
	}
	return len(st.lang.endings) == 0
}

func (st *state) sentence(s sentence, els []elem) {
	ts := s.toks
	bounds := func(from, to int) (int, int) {
		if to == len(ts) {
			return ts[from].start, s.end
		}
		return ts[from].start, ts[to-1].end
	}
	lead, explicit := st.lang.purposeLead(ts, els)
	if explicit || lead < len(ts) && st.describes(ts, lead) {
		if lead > 0 {
			start, end := bounds(0, lead)
			st.route(els[0].atom, start, end)
		}
		start, end := bounds(lead, len(ts))
		body := start
		if explicit {
			body = ts[lead+2].start
		}
		st.purpose(strings.TrimSpace(st.text[body:end]), start, end)
		st.clean = false
		return
	}
	if kind, detail := st.structure(ts, els); kind != "" {
		st.carry(els)
		st.reject(s, els, kind, detail)
		return
	}
	for _, e := range els {
		if e.kind != eLoc {
			continue
		}
		if detail := st.locationProblem(e.loc); detail != "" {
			st.loc, st.cur = locBlocked, nil
			st.reject(s, els, "unsupported_constraint", detail)
			return
		}
	}
	type region struct {
		from int
		to   int
	}
	var regions []region
	pending := -1
	for _, e := range els {
		switch e.kind {
		case eAtom:
			from := e.from
			if pending >= 0 {
				from, pending = pending, -1
			}
			regions = append(regions, region{from, e.to})
		case eBack:
			if len(regions) > 0 && pending < 0 {
				regions[len(regions)-1].to = e.to
			} else if pending < 0 {
				pending = e.from
			}
		case eFields, eLoc, eFwd:
			if pending < 0 {
				pending = e.from
			}
		}
	}
	if len(regions) == 0 {
		start, end := bounds(0, len(ts))
		for _, e := range els {
			if e.kind == eLoc {
				st.loc = e.loc
			}
		}
		st.cur, st.clean = nil, false
		st.understood(start, end, "location", "", st.lang.text("location_set", st.lang.locationNames[locKeys[st.loc]]))
		return
	}
	regions[len(regions)-1].to = len(ts)
	first := 0
	for first < len(els) && els[first].kind == eFwd {
		first++
	}
	leading := first
	for leading < len(els) && els[leading].kind == eAtom && els[leading].atom.kind != "method_path" && els[leading].atom.kind != "response_fields" {
		leading++
	}
	if leading == first || leading+1 >= len(els) || els[leading].kind != eLoc || els[leading+1].kind != eFields {
		leading = 0
	}
	type early struct {
		atom  atom
		start int
		end   int
	}
	var held []early
	var open *target
	used, located := false, false
	index := 0
	for position, e := range els {
		switch e.kind {
		case eFields:
			open = &target{names: e.names, loc: st.loc, explicit: located}
			st.cur, used = open, false
			for _, item := range held {
				st.param(item.atom, st.cur, item.start, item.end)
				used = true
			}
			held = nil
		case eLoc:
			st.loc, located = e.loc, true
			if open != nil && !used {
				open.loc, open.explicit = e.loc, true
			} else {
				open, st.cur = nil, nil
			}
		case eAtom:
			start, end := bounds(regions[index].from, regions[index].to)
			index++
			switch e.atom.kind {
			case "method_path":
				st.route(e.atom, start, end)
				continue
			case "response_fields":
				st.response(e.atom, start, end)
			default:
				if position < leading {
					held = append(held, early{e.atom, start, end})
				} else {
					st.param(e.atom, st.cur, start, end)
					used = true
				}
			}
			st.clean = false
		}
	}
}
