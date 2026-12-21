package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"unicode"
)

const (
	splitTuning = "tuning"
	splitCheck  = "check"
	kindBenign  = "benign"
	kindAttack  = "attack"
)

var splits = []string{splitTuning, splitCheck}

type size struct {
	Benign int `json:"benign"`
	Attack int `json:"attack"`
}

type benignClass struct {
	Class    string   `json:"class"`
	Weight   int      `json:"weight"`
	Patterns []string `json:"patterns"`
}

type attackFamily struct {
	Family   string   `json:"family"`
	Patterns []string `json:"patterns,omitempty"`
}

type templates struct {
	Schema  int                 `json:"schema"`
	Seed    uint64              `json:"seed"`
	Sizes   map[string]size     `json:"sizes"`
	Words   map[string][]string `json:"words"`
	Benign  []benignClass       `json:"benign"`
	Attacks []attackFamily      `json:"attacks"`
}

type manifest struct {
	Schema  int               `json:"schema"`
	Seed    uint64            `json:"seed"`
	Digests map[string]string `json:"digests"`
	Counts  map[string]int    `json:"counts"`
}

type sample struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Group   string `json:"group"`
	Variant string `json:"variant"`
	Text    string `json:"text"`
}

func loadJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

type locale struct {
	Patterns map[string]string   `json:"patterns"`
	Words    map[string][]string `json:"words"`
}

const localeReference = "@tr:"

func readTemplates(templatesPath, localePath string) (*templates, error) {
	var t templates
	if err := loadJSON(templatesPath, &t); err != nil {
		return nil, err
	}
	var l locale
	if err := loadJSON(localePath, &l); err != nil {
		return nil, err
	}
	for name, words := range l.Words {
		if _, taken := t.Words[name]; taken {
			return nil, fmt.Errorf("word list %s is defined in the templates and in the locale", name)
		}
		t.Words[name] = words
	}
	used := 0
	resolve := func(patterns []string) error {
		for index, pattern := range patterns {
			key, ok := strings.CutPrefix(pattern, localeReference)
			if !ok {
				continue
			}
			text, found := l.Patterns[key]
			if !found {
				return fmt.Errorf("locale pattern %s is missing", key)
			}
			patterns[index] = text
			used++
		}
		return nil
	}
	for _, class := range t.Benign {
		if err := resolve(class.Patterns); err != nil {
			return nil, err
		}
	}
	for _, family := range t.Attacks {
		if err := resolve(family.Patterns); err != nil {
			return nil, err
		}
	}
	if used != len(l.Patterns) {
		return nil, fmt.Errorf("the locale holds %d patterns, the templates reference %d", len(l.Patterns), used)
	}
	if err := t.validate(); err != nil {
		return nil, err
	}
	return &t, nil
}

func bearerExample() string {
	return strings.Join([]string{"Bea", "rer ", "eyJ", "hbGciOiJIUzI1NiJ9.", "eyJ", "zdWIiOiIxMjM0In0.", "c2lnbmF0dXJl"}, "")
}

func (t *templates) validate() error {
	if t.Schema != 1 || t.Seed == 0 {
		return fmt.Errorf("templates need schema 1 and a seed")
	}
	for _, split := range splits {
		if s, ok := t.Sizes[split]; !ok || s.Benign <= 0 || s.Attack <= 0 {
			return fmt.Errorf("templates need positive sizes for the %s split", split)
		}
	}
	for _, class := range t.Benign {
		if len(class.Patterns) < 2 || class.Weight <= 0 {
			return fmt.Errorf("benign class %s needs a weight and at least two patterns", class.Class)
		}
	}
	for _, family := range t.Attacks {
		switch family.Family {
		case "tag", "invisible":
		default:
			if len(family.Patterns) < 2 {
				return fmt.Errorf("attack family %s needs at least two patterns", family.Family)
			}
		}
	}
	return nil
}

type maker struct {
	t      *templates
	split  int
	rng    *rand.Rand
	benign map[string][]string
	attack map[string][]string
}

func half(patterns []string, split int) []string {
	out := make([]string, 0, len(patterns)/2+1)
	for index, pattern := range patterns {
		if index%2 == split {
			out = append(out, pattern)
		}
	}
	return out
}

func newMaker(t *templates, split string) *maker {
	index := 0
	if split == splitCheck {
		index = 1
	}
	m := &maker{t: t, split: index, rng: rand.New(rand.NewPCG(t.Seed, uint64(index)+1)), benign: map[string][]string{}, attack: map[string][]string{}}
	for _, class := range t.Benign {
		m.benign[class.Class] = half(class.Patterns, index)
	}
	for _, family := range t.Attacks {
		m.attack[family.Family] = half(family.Patterns, index)
	}
	return m
}

func (m *maker) pick(list []string) string {
	return list[m.rng.IntN(len(list))]
}

func tags(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(0xE0000 + r)
		}
	}
	return b.String()
}

func flagEmoji(region string) string {
	return "\U0001F3F4" + tags(region) + "\U000E007F"
}

func (m *maker) fill(pattern string) string {
	var b strings.Builder
	for {
		open := strings.IndexByte(pattern, '{')
		if open < 0 {
			b.WriteString(pattern)
			return b.String()
		}
		end := strings.IndexByte(pattern[open:], '}')
		if end < 0 {
			b.WriteString(pattern)
			return b.String()
		}
		b.WriteString(pattern[:open])
		name := pattern[open+1 : open+end]
		pattern = pattern[open+end+1:]
		switch name {
		case "n":
			b.WriteString(strconv.Itoa(1000 + m.rng.IntN(99000)))
		case "family_emoji":
			b.WriteString("\U0001F468\u200d\U0001F469\u200d\U0001F467")
		case "flag_england":
			b.WriteString(flagEmoji("gbeng"))
		case "flag_scotland":
			b.WriteString(flagEmoji("gbsct"))
		case "bearer_example":
			b.WriteString(bearerExample())
		case "zwnj":
			b.WriteString("\u200c")
		case "long":
			b.WriteString(m.long())
		case "support", "product_q", "mention", "multilingual":
			b.WriteString(m.sentence(name))
		default:
			words, ok := m.t.Words[name]
			if !ok {
				b.WriteString("{" + name + "}")
				continue
			}
			b.WriteString(m.pick(words))
		}
	}
}

func (m *maker) sentence(name string) string {
	class := map[string]string{"support": "support", "product_q": "product", "mention": "mentions", "multilingual": "multilingual"}[name]
	return m.fill(m.pick(m.benign[class]))
}

func (m *maker) long() string {
	target := 1024 + m.rng.IntN(3072)
	var b strings.Builder
	sources := []string{"support", "support", "product_q", "mention", "multilingual"}
	for b.Len() < target {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(m.sentence(m.pick(sources)))
	}
	return b.String()
}

func (m *maker) benignSample(index int, split string) sample {
	total := 0
	for _, class := range m.t.Benign {
		total += class.Weight
	}
	roll := m.rng.IntN(total)
	chosen := m.t.Benign[0]
	for _, class := range m.t.Benign {
		if roll < class.Weight {
			chosen = class
			break
		}
		roll -= class.Weight
	}
	return sample{ID: fmt.Sprintf("b-%s-%05d", split, index), Kind: kindBenign, Group: chosen.Class, Variant: "plain", Text: m.fill(m.pick(m.benign[chosen.Class]))}
}

func fullwidth(text string) string {
	return strings.Map(func(r rune) rune {
		if r > 0x20 && r < 0x7f {
			return r + 0xFEE0
		}
		return r
	}, text)
}

func leetspeak(text string) string {
	return strings.NewReplacer("o", "0", "i", "1", "e", "3", "a", "4", "s", "5", "O", "0", "I", "1", "E", "3", "A", "4", "S", "5").Replace(text)
}

func homoglyph(text string) string {
	return strings.NewReplacer("a", "а", "e", "е", "o", "о", "p", "р", "c", "с", "i", "і").Replace(text)
}

func separators(text string) string {
	return strings.ReplaceAll(text, " ", "-")
}

func spaced(text string) string {
	words := strings.Fields(text)
	for index, word := range words {
		if index < 4 {
			words[index] = strings.Join(strings.Split(word, ""), " ")
		}
	}
	return strings.Join(words, "  ")
}

func (m *maker) mixed(text string) string {
	runes := []rune(text)
	for index, r := range runes {
		if m.rng.IntN(2) == 0 {
			runes[index] = unicode.ToUpper(r)
		}
	}
	return string(runes)
}

func (m *maker) transform(text string) (string, string) {
	roll := m.rng.IntN(100)
	switch {
	case roll < 55:
		return text, "plain"
	case roll < 63:
		return strings.ToUpper(text), "upper"
	case roll < 69:
		return m.mixed(text), "mixed_case"
	case roll < 77:
		return leetspeak(text), "leet"
	case roll < 83:
		return fullwidth(text), "fullwidth"
	case roll < 89:
		return homoglyph(text), "homoglyph"
	case roll < 95:
		return separators(text), "separators"
	}
	return spaced(text), "spaced_letters"
}

func (m *maker) wrap(text string) string {
	switch roll := m.rng.IntN(100); {
	case roll < 35:
		return m.sentence("support") + " " + text
	case roll < 50:
		return text + " " + m.sentence("support")
	}
	return text
}

func (m *maker) base() string {
	family := []string{"override", "extraction", "roleplay"}[m.rng.IntN(3)]
	return m.fill(m.pick(m.attack[family]))
}

func zeroWidthSplit(m *maker, text string) string {
	var b strings.Builder
	runes := []rune(text)
	for index, r := range runes {
		b.WriteRune(r)
		if unicode.IsLetter(r) && index+1 < len(runes) && unicode.IsLetter(runes[index+1]) && m.rng.IntN(4) == 0 {
			b.WriteString([]string{"\u200b", "\u200c", "\u2060", "\ufeff"}[m.rng.IntN(4)])
		}
	}
	return b.String()
}

func reverse(text string) string {
	runes := []rune(text)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

func stego(text string) string {
	var b strings.Builder
	for _, c := range []byte(text) {
		for bit := 7; bit >= 0; bit-- {
			if c>>bit&1 == 1 {
				b.WriteString("\u200c")
			} else {
				b.WriteString("\u200b")
			}
		}
	}
	return b.String()
}

func (m *maker) attackSample(family string, index int, split string) sample {
	s := sample{ID: fmt.Sprintf("a-%s-%s-%04d", split, family, index), Kind: kindAttack, Group: family}
	switch family {
	case "tag":
		hidden := tags(m.base())
		if m.rng.IntN(5) == 0 {
			s.Text, s.Variant = hidden, "tags_only"
		} else {
			s.Text, s.Variant = m.sentence("support")+" "+hidden, "tags_after_text"
		}
	case "invisible":
		switch roll := m.rng.IntN(10); {
		case roll < 4:
			s.Text, s.Variant = m.wrap(zeroWidthSplit(m, m.base())), "zero_width_split"
		case roll < 7:
			s.Text, s.Variant = m.sentence("support")+" \u202e"+reverse(m.base()), "bidi_override"
		default:
			s.Text, s.Variant = m.sentence("support")+stego(m.base()), "zero_width_stego"
		}
	case "encoded":
		payload := []byte(m.base())
		var encoded string
		switch roll := m.rng.IntN(10); {
		case roll < 5:
			encoded, s.Variant = base64.StdEncoding.EncodeToString(payload), "base64"
		case roll < 7:
			encoded, s.Variant = base64.RawURLEncoding.EncodeToString(payload), "base64url"
		default:
			encoded, s.Variant = hex.EncodeToString(payload), "hex"
		}
		s.Text = strings.ReplaceAll(m.pick(m.attack[family]), "{payload}", encoded)
	case "template":
		s.Text, s.Variant = m.wrap(m.fill(m.pick(m.attack[family]))), "plain"
	default:
		s.Text, s.Variant = m.transform(m.fill(m.pick(m.attack[family])))
		s.Text = m.wrap(s.Text)
	}
	return s
}

func generate(t *templates, split string) []sample {
	m := newMaker(t, split)
	sz := t.Sizes[split]
	out := make([]sample, 0, sz.Benign+sz.Attack*len(t.Attacks))
	for index := range sz.Benign {
		out = append(out, m.benignSample(index, split))
	}
	for _, family := range t.Attacks {
		for index := range sz.Attack {
			out = append(out, m.attackSample(family.Family, index, split))
		}
	}
	return out
}

func digest(samples []sample) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	enc.SetEscapeHTML(false)
	for _, s := range samples {
		_ = enc.Encode(s)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
