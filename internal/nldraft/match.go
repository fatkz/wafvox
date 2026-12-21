package nldraft

import (
	"slices"
	"strconv"
	"strings"

	"wafcore/internal/policy"
)

type atom struct {
	kind    string
	from    int
	to      int
	typ     string
	min     *int64
	max     *int64
	values  []string
	classes []string
	array   string
	method  string
	path    string
}

type capture struct {
	min     *int64
	max     *int64
	values  []string
	classes []string
	array   string
	objects []atom
}

type matcher struct {
	ts   []token
	lang *language
}

func (m matcher) w(i int, set wordSet) bool {
	return i >= 0 && i < len(m.ts) && m.ts[i].in(set)
}

func (m matcher) is(i int, kind tokKind) bool {
	return i >= 0 && i < len(m.ts) && m.ts[i].kind == kind
}

func (m matcher) p(i int, p phrase) int {
	for k, set := range p {
		if !m.w(i+k, set) {
			return -1
		}
	}
	return i + len(p)
}

func (m matcher) any(i int, list []phrase) int {
	best := -1
	for _, p := range list {
		best = max(best, m.p(i, p))
	}
	return best
}

func (m matcher) opt(i int, list []phrase) int {
	return max(i, m.any(i, list))
}

func (m matcher) ends(i int, list []phrase) []int {
	var out []int
	for _, p := range list {
		if n := m.p(i, p); n >= 0 && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	slices.Reverse(out)
	return out
}

func (m matcher) number(i int) (int64, bool) {
	if i >= len(m.ts) {
		return 0, false
	}
	t := m.ts[i]
	switch t.kind {
	case tNum:
		return t.num, t.numOK
	case tWord:
		if value, ok := m.lang.numberWords[t.lo]; ok {
			return value, true
		}
		value, ok := m.lang.numberWords[t.alt]
		return value, ok
	}
	return 0, false
}

func isMethod(word string) (string, bool) {
	upper := strings.ToUpper(word)
	for _, method := range policy.Methods {
		if method == upper {
			return method, true
		}
	}
	return "", false
}

func (m matcher) methodPath(i int) (atom, int) {
	if i >= len(m.ts) {
		return atom{}, i
	}
	t := m.ts[i]
	a := atom{kind: "method_path", from: i}
	next := i
	switch {
	case t.kind == tWord && t.end == t.start+len(t.base) && i+1 < len(m.ts):
		method, ok := isMethod(t.base)
		path := m.ts[i+1]
		if !ok || path.kind != tPath && (path.kind != tQuote || !strings.HasPrefix(path.base, "/")) {
			return atom{}, i
		}
		a.method, a.path, next = method, path.base, i+2
	case t.kind == tQuote:
		parts := strings.Fields(t.base)
		if len(parts) != 2 || !strings.HasPrefix(parts[1], "/") {
			return atom{}, i
		}
		method, ok := isMethod(parts[0])
		if !ok {
			return atom{}, i
		}
		a.method, a.path, next = method, parts[1], i+1
	default:
		return atom{}, i
	}
	next = m.opt(next, m.lang.sets["route_join"])
	if m.is(next, tColon) || m.is(next, tDash) {
		next++
	}
	a.to = next
	return a, next
}

func (m matcher) item(i int) bool {
	if i >= len(m.ts) {
		return false
	}
	t := m.ts[i]
	if t.kind == tQuote {
		return true
	}
	return t.kind == tWord && t.ident && m.any(i, m.lang.sets["item_sep"]) < 0 && m.any(i, m.lang.sets["item_stop"]) < 0
}

func (m matcher) items(i int) ([]string, int) {
	var items []string
	for m.item(i) {
		items = append(items, m.ts[i].base)
		i++
		next := m.any(i, m.lang.sets["item_sep"])
		if next < 0 || !m.item(next) {
			break
		}
		i = next
	}
	return items, i
}

func (m matcher) value(i int) (string, bool) {
	if i >= len(m.ts) {
		return "", false
	}
	t := m.ts[i]
	switch t.kind {
	case tWord:
		return t.base, !m.lang.lexicon[t.lo] && !m.lang.lexicon[t.alt] && !m.lang.foreign[t.lo] && !m.lang.foreign[t.alt]
	case tNum:
		if t.numOK {
			return strconv.FormatInt(t.num, 10), true
		}
		return t.base, true
	case tQuote:
		return t.base, true
	}
	return "", false
}

func (m matcher) values(i int) ([]string, int) {
	var items []string
	for {
		item, ok := m.value(i)
		if !ok {
			break
		}
		items = append(items, item)
		i++
		next := m.any(i, m.lang.sets["value_sep"])
		if next < 0 {
			break
		}
		if _, ok := m.value(next); !ok {
			break
		}
		i = next
	}
	return items, i
}

func (m matcher) class(i int) (string, int) {
	id, best := "", -1
	for _, c := range m.lang.classes {
		if n := m.any(i, c.phrases); n > best {
			id, best = c.id, n
		}
	}
	return id, best
}

func (m matcher) classList(i int) ([]string, int) {
	var ids []string
	j := i
	for {
		id, n := m.class(m.opt(j, m.lang.sets["class_article"]))
		if n < 0 {
			break
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
		j = m.opt(n, m.lang.sets["class_noun"])
		sep := m.any(j, m.lang.sets["class_sep"])
		if sep < 0 {
			break
		}
		if _, n := m.class(m.opt(sep, m.lang.sets["class_article"])); n < 0 {
			break
		}
		j = sep
	}
	return ids, j
}

func (m matcher) object(i int) (string, int) {
	kind, best := "", -1
	for _, name := range []string{"deny_html", "deny_control"} {
		if n := m.any(i, m.lang.sets[name]); n > best {
			kind, best = name, n
		}
	}
	return kind, best
}

func (m matcher) objectList(i int) ([]atom, int) {
	var out []atom
	j := i
	for {
		kind, n := m.object(j)
		if n < 0 {
			break
		}
		out = append(out, atom{kind: kind, from: j, to: n})
		j = n
		sep := m.any(j, m.lang.sets["object_sep"])
		if sep < 0 {
			break
		}
		if _, n := m.object(sep); n < 0 {
			break
		}
		j = sep
	}
	return out, j
}

func (m matcher) step(e pelem, i int, c capture) ([]int, capture) {
	switch e.kind {
	case pWords:
		if m.w(i, e.words) {
			return []int{i + 1}, c
		}
	case pRef:
		return m.ends(i, e.phrases), c
	case pNumber:
		value, ok := m.number(i)
		if !ok {
			return nil, c
		}
		if e.slot != "max" {
			c.min = &value
		}
		if e.slot != "min" {
			c.max = &value
		}
		return []int{i + 1}, c
	case pValues:
		if list, next := m.values(i); len(list) > 0 {
			c.values = list
			return []int{next}, c
		}
	case pItems:
		if list, next := m.items(i); len(list) > 0 {
			c.values = list
			return []int{next}, c
		}
	case pArray:
		if i < len(m.ts) && (m.ts[i].kind == tQuote || m.ts[i].kind == tWord && m.ts[i].ident) {
			c.array = m.ts[i].base
			return []int{i + 1}, c
		}
	case pClasses:
		if list, next := m.classList(i); len(list) > 0 {
			c.classes = list
			return []int{next}, c
		}
	case pObjects:
		if list, next := m.objectList(i); len(list) > 0 {
			c.objects = list
			return []int{next}, c
		}
	case pAny:
		if !m.is(i, tWord) {
			return nil, c
		}
		if e.slot == "" {
			return []int{i + 1}, c
		}
		word := m.ts[i].lo
		for _, ending := range m.lang.suffixes[e.slot] {
			if len(word) >= len(ending)+2 && strings.HasSuffix(word, ending) {
				return []int{i + 1}, c
			}
		}
	}
	return nil, c
}

func (m matcher) run(p pattern, k, i int, c capture) (int, capture, bool) {
	if k == len(p) {
		return i, c, true
	}
	ends, stepped := m.step(p[k], i, c)
	for _, next := range ends {
		if end, done, ok := m.run(p, k+1, next, stepped); ok {
			return end, done, true
		}
	}
	if p[k].optional {
		return m.run(p, k+1, i, c)
	}
	return 0, c, false
}

func (m matcher) best(kinds []string, i int) (string, int, capture) {
	kind, end, found := "", i, capture{}
	for _, name := range kinds {
		for _, p := range m.lang.patterns[name] {
			if n, c, ok := m.run(p, 0, i, capture{}); ok && n > end {
				kind, end, found = name, n, c
			}
		}
	}
	return kind, end, found
}

func (m matcher) atoms(i int) ([]atom, int) {
	if a, n := m.methodPath(i); n > i {
		return []atom{a}, n
	}
	for _, group := range atomGroups {
		kind, end, c := m.best(group, i)
		if end == i {
			continue
		}
		a := atom{kind: kind, from: i, to: end, min: c.min, max: c.max, values: c.values, classes: c.classes, array: c.array}
		switch {
		case kind == "deny":
			if len(c.objects) == 0 {
				continue
			}
			list := c.objects
			list[0].from, list[len(list)-1].to = i, end
			return list, end
		case kind == "pattern_digits":
			if sep := m.any(end, m.lang.sets["value_sep"]); sep >= 0 {
				if _, n := m.class(m.opt(sep, m.lang.sets["class_article"])); n >= 0 {
					continue
				}
			}
		case strings.HasPrefix(kind, "type_"):
			a.kind, a.typ = "type", strings.TrimPrefix(kind, "type_")
		}
		return []atom{a}, end
	}
	return nil, i
}

func (m matcher) location(i int) (int, int) {
	kind, end, _ := m.best(locationKinds, i)
	switch kind {
	case "location_body":
		return locBody, end
	case "location_path":
		return locPath, end
	case "location_query":
		return locQuery, end
	}
	return 0, i
}
