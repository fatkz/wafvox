package nldraft

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

//go:embed lexicon/*.json
var lexiconFiles embed.FS

const primaryLanguage = "en"

type wordSet map[string]bool

type phrase []wordSet

type classFile struct {
	Label   string   `json:"label"`
	Phrases []string `json:"phrases"`
}

type lexiconFile struct {
	Language       string              `json:"language"`
	DetectLetters  string              `json:"detect_letters"`
	CaseMap        [][2]string         `json:"case_map"`
	Normalize      [][2]string         `json:"normalize"`
	NumberSuffixes []string            `json:"number_suffixes"`
	Apostrophe     []string            `json:"apostrophe_suffixes"`
	Thousands      string              `json:"thousands_separator"`
	NumberWords    map[string]string   `json:"number_words"`
	SoftWords      []string            `json:"soft_words"`
	FunctionWords  []string            `json:"function_words"`
	Stopwords      []string            `json:"stopwords"`
	Suffixes       map[string][]string `json:"suffixes"`
	Purpose        struct {
		Endings      []string `json:"endings"`
		BlockedStems []string `json:"blocked_stems"`
	} `json:"purpose"`
	Sets          map[string][]string  `json:"sets"`
	Patterns      map[string][]string  `json:"patterns"`
	Classes       map[string]classFile `json:"classes"`
	TypeNames     map[string]string    `json:"type_names"`
	LocationNames map[string]string    `json:"location_names"`
	Messages      map[string]string    `json:"messages"`
}

const (
	pWords = iota
	pRef
	pNumber
	pValues
	pItems
	pArray
	pClasses
	pObjects
	pAny
)

type pelem struct {
	kind     int
	optional bool
	words    wordSet
	phrases  []phrase
	slot     string
}

type pattern []pelem

type class struct {
	id      string
	label   string
	phrases []phrase
}

type language struct {
	code          string
	letters       string
	caseMap       map[rune]rune
	normalize     *strings.Replacer
	numberSuffix  wordSet
	apostrophe    wordSet
	thousands     byte
	numberWords   map[string]int64
	lexicon       wordSet
	soft          wordSet
	function      wordSet
	stop          wordSet
	foreign       wordSet
	suffixes      map[string][]string
	endings       []string
	blockedStems  []string
	sets          map[string][]phrase
	patterns      map[string][]pattern
	classes       []class
	typeNames     map[string]string
	locationNames map[string]string
	messages      map[string]string
}

var requiredSets = []string{
	"connectors", "list_joiners", "soft_joiners", "fill_back", "fill_forward", "purpose_neutral", "purpose_heads",
	"value_sep", "item_sep", "class_sep", "object_sep", "item_stop", "class_noun", "class_article", "deny_html", "deny_control", "route_join",
}

var atomGroups = [][]string{
	{"response_fields"},
	{"pattern_digits"},
	{"single", "multi"},
	{"enum"},
	{"deny"},
	{"length", "range"},
	{"required", "optional"},
	{"type_integer", "type_number", "type_string", "type_boolean"},
	{"allow_chars"},
}

var locationKinds = []string{"location_body", "location_path", "location_query"}

var languages = loadLanguages()

func loadLanguages() []*language {
	entries, err := lexiconFiles.ReadDir("lexicon")
	if err != nil {
		panic(fmt.Sprintf("nldraft: lexicon directory is unreadable: %v", err))
	}
	var out []*language
	for _, entry := range entries {
		data, err := lexiconFiles.ReadFile("lexicon/" + entry.Name())
		if err != nil {
			panic(fmt.Sprintf("nldraft: lexicon %s is unreadable: %v", entry.Name(), err))
		}
		lang, err := compileLanguage(data)
		if err != nil {
			panic(fmt.Sprintf("nldraft: lexicon %s is invalid: %v", entry.Name(), err))
		}
		out = append(out, lang)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].code == primaryLanguage) != (out[j].code == primaryLanguage) {
			return out[i].code == primaryLanguage
		}
		return out[i].code < out[j].code
	})
	if len(out) == 0 {
		panic("nldraft: no lexicon is embedded")
	}
	for _, l := range out {
		l.foreign = wordSet{}
		for _, other := range out {
			for word := range other.function {
				if other != l && !l.lexicon[word] {
					l.foreign[word] = true
				}
			}
		}
	}
	return out
}

func (l *language) register(alternatives string) wordSet {
	set := wordSet{}
	for word := range strings.SplitSeq(alternatives, "|") {
		if word == "" {
			continue
		}
		set[word] = true
		if !l.soft[word] && word != "," && word != ":" && word != "-" {
			l.lexicon[word] = true
		}
	}
	return set
}

func (l *language) phrase(text string) phrase {
	parts := strings.Fields(text)
	out := make(phrase, len(parts))
	for i, part := range parts {
		out[i] = l.register(part)
	}
	return out
}

func (l *language) phrases(list []string) []phrase {
	out := make([]phrase, 0, len(list))
	for _, text := range list {
		if p := l.phrase(text); len(p) > 0 {
			out = append(out, p)
		}
	}
	return out
}

func (l *language) compilePattern(text string) (pattern, error) {
	var out pattern
	for _, part := range strings.Fields(text) {
		e := pelem{}
		if len(part) > 1 && strings.HasSuffix(part, "?") {
			e.optional = true
			part = part[:len(part)-1]
		}
		switch {
		case strings.HasPrefix(part, "<") && strings.HasSuffix(part, ">"):
			name, option, _ := strings.Cut(part[1:len(part)-1], "~")
			switch name {
			case "min", "max", "exact":
				e.kind, e.slot = pNumber, name
			case "values":
				e.kind = pValues
			case "items":
				e.kind = pItems
			case "array":
				e.kind = pArray
			case "classes":
				e.kind = pClasses
			case "objects":
				e.kind = pObjects
			case "any":
				e.kind, e.slot = pAny, option
				if _, ok := l.suffixes[option]; option != "" && !ok {
					return nil, fmt.Errorf("pattern %q uses unknown suffix list %q", text, option)
				}
			default:
				return nil, fmt.Errorf("pattern %q uses unknown slot %q", text, name)
			}
		case strings.HasPrefix(part, "@"):
			set, ok := l.sets[part[1:]]
			if !ok {
				return nil, fmt.Errorf("pattern %q uses unknown set %q", text, part[1:])
			}
			e.kind, e.phrases = pRef, set
		default:
			e.kind, e.words = pWords, l.register(part)
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("pattern is empty")
	}
	return out, nil
}

func plain(list []string) wordSet {
	set := wordSet{}
	for _, word := range list {
		set[word] = true
	}
	return set
}

func compileLanguage(data []byte) (*language, error) {
	var file lexiconFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, err
	}
	if file.Language == "" {
		return nil, fmt.Errorf("language code is missing")
	}
	l := &language{
		code:          file.Language,
		letters:       file.DetectLetters,
		caseMap:       map[rune]rune{},
		numberSuffix:  plain(file.NumberSuffixes),
		apostrophe:    plain(file.Apostrophe),
		numberWords:   map[string]int64{},
		lexicon:       wordSet{},
		soft:          plain(file.SoftWords),
		function:      plain(file.FunctionWords),
		stop:          plain(file.Stopwords),
		suffixes:      file.Suffixes,
		endings:       file.Purpose.Endings,
		blockedStems:  file.Purpose.BlockedStems,
		sets:          map[string][]phrase{},
		patterns:      map[string][]pattern{},
		typeNames:     file.TypeNames,
		locationNames: file.LocationNames,
		messages:      file.Messages,
	}
	if file.Thousands != "." && file.Thousands != "," {
		return nil, fmt.Errorf("thousands separator must be a dot or a comma")
	}
	l.thousands = file.Thousands[0]
	for _, pair := range file.CaseMap {
		from, fromSize := utf8.DecodeRuneInString(pair[0])
		to, toSize := utf8.DecodeRuneInString(pair[1])
		if fromSize != len(pair[0]) || toSize != len(pair[1]) || fromSize == 0 || toSize == 0 {
			return nil, fmt.Errorf("case map entry %q must map one letter to one letter", pair)
		}
		l.caseMap[from] = to
	}
	var replacements []string
	for _, pair := range file.Normalize {
		replacements = append(replacements, pair[0], pair[1])
	}
	l.normalize = strings.NewReplacer(replacements...)
	for value, words := range file.NumberWords {
		number, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("number word key %q is not a number", value)
		}
		for word := range l.register(words) {
			l.numberWords[word] = number
		}
	}
	names := make([]string, 0, len(file.Sets))
	for name := range file.Sets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		l.sets[name] = l.phrases(file.Sets[name])
	}
	for _, name := range requiredSets {
		if _, ok := l.sets[name]; !ok {
			return nil, fmt.Errorf("set %q is missing", name)
		}
	}
	kinds := slices.Concat(atomGroups...)
	kinds = append(kinds, locationKinds...)
	for _, kind := range kinds {
		list, ok := file.Patterns[kind]
		if !ok {
			return nil, fmt.Errorf("patterns for %q are missing", kind)
		}
		for _, text := range list {
			compiled, err := l.compilePattern(text)
			if err != nil {
				return nil, err
			}
			l.patterns[kind] = append(l.patterns[kind], compiled)
		}
	}
	if len(file.Patterns) != len(kinds) {
		return nil, fmt.Errorf("patterns define an unknown kind")
	}
	ids := make([]string, 0, len(file.Classes))
	for id := range file.Classes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		l.classes = append(l.classes, class{id: id, label: file.Classes[id].Label, phrases: l.phrases(file.Classes[id].Phrases)})
	}
	return l, nil
}

func (l *language) lower(s string, mapped bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if to, ok := l.caseMap[r]; ok && mapped {
			b.WriteRune(to)
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return l.normalize.Replace(b.String())
}

func (l *language) text(key string, args ...any) string {
	template, ok := l.messages[key]
	if !ok {
		return key
	}
	if len(args) == 0 {
		return template
	}
	return fmt.Sprintf(template, args...)
}

func (l *language) knows(word string) bool {
	return l.lexicon[word] || l.function[word] || l.stop[word]
}

func (l *language) label(id string) string {
	for _, c := range l.classes {
		if c.id == id {
			return c.label
		}
	}
	return id
}

func detect(text string) *language {
	best := languages[0]
	if len(languages) == 1 {
		return best
	}
	scores := make([]int, len(languages))
	start := -1
	count := func(end int) {
		if start < 0 {
			return
		}
		word := text[start:end]
		start = -1
		if utf8.RuneCountInString(word) < 2 {
			return
		}
		for i, l := range languages {
			if l.knows(l.lower(word, false)) || l.knows(l.lower(word, true)) {
				scores[i]++
			}
		}
	}
	for i, r := range text {
		for k, l := range languages {
			if strings.ContainsRune(l.letters, r) {
				scores[k]++
			}
		}
		if unicode.IsLetter(r) || unicode.Is(unicode.Mn, r) {
			if start < 0 {
				start = i
			}
			continue
		}
		count(i)
	}
	count(len(text))
	top := scores[0]
	for i, score := range scores {
		if score > top {
			best, top = languages[i], score
		}
	}
	return best
}
