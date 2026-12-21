package quality

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	CarrierSearch  = "search"
	CarrierOrder   = "order"
	CarrierContact = "contact"

	searchLimit  = 100
	noteLimit    = 200
	messageLimit = 1000
	orderLimit   = 4096
	attempts     = 200
)

var splitOrder = []string{SplitTuning, SplitCheck}

func decodeFile(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(into)
}

func Load(path string) (*Templates, error) {
	var t Templates
	if err := decodeFile(path, &t); err != nil {
		return nil, fmt.Errorf("quality templates: %w", err)
	}
	if t.Schema != 1 || t.Seed == 0 || len(t.Legitimate) == 0 || len(t.Violations) == 0 {
		return nil, errors.New("quality templates: schema, seed, legitimate classes and violation classes are required")
	}
	for _, name := range splitOrder {
		if size := t.Splits[name]; size.Legitimate <= 0 || size.Violations <= 0 {
			return nil, fmt.Errorf("quality templates: the %s split has no size", name)
		}
	}
	for _, class := range t.Legitimate {
		if class.Class == "" || class.Weight <= 0 || len(class.Patterns) == 0 || !known(class.Carrier) {
			return nil, fmt.Errorf("quality templates: legitimate class %q is incomplete", class.Class)
		}
	}
	for _, class := range t.Violations {
		security := class.Group == GroupSecurity && len(class.Carriers) > 0 && len(class.Payloads) > 0
		validation := class.Group == GroupValidation && forms[class.Form] != nil
		if class.Class == "" || class.Weight <= 0 || !security && !validation {
			return nil, fmt.Errorf("quality templates: violation class %q is incomplete", class.Class)
		}
		for _, carrier := range class.Carriers {
			if !known(carrier) {
				return nil, fmt.Errorf("quality templates: violation class %q names the unknown carrier %q", class.Class, carrier)
			}
		}
	}
	return &t, nil
}

func LoadManifest(path string) (Manifest, error) {
	var m Manifest
	if err := decodeFile(path, &m); err != nil {
		return Manifest{}, fmt.Errorf("quality manifest: %w", err)
	}
	return m, nil
}

func known(carrier string) bool {
	return carrier == CarrierSearch || carrier == CarrierOrder || carrier == CarrierContact
}

func Key(s Sample) string {
	return s.Method + " " + s.Path + "\n" + s.ContentType + "\n" + s.Body
}

func Digest(samples []Sample) string {
	sum := sha256.New()
	for _, s := range samples {
		fmt.Fprintf(sum, "%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%s\x1f%v\x1e", s.ID, s.Split, s.Label, s.Group, s.Class, s.Method, s.Path+"\x1f"+s.ContentType, s.Body, s.Expect)
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil))
}

type maker struct {
	t *Templates
	r *rand.Rand
}

func (m *maker) pick(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[m.r.IntN(len(list))]
}

func (m *maker) fill(pattern string) string {
	var out strings.Builder
	for {
		open := strings.IndexByte(pattern, '{')
		if open < 0 {
			break
		}
		end := strings.IndexByte(pattern[open:], '}')
		if end < 0 {
			break
		}
		name := pattern[open+1 : open+end]
		out.WriteString(pattern[:open])
		pattern = pattern[open+end+1:]
		switch name {
		case "number":
			out.WriteString(strconv.Itoa(100 + m.r.IntN(99900)))
		case "n":
			out.WriteString(strconv.Itoa(1 + m.r.IntN(9)))
		case "percent":
			out.WriteString(strconv.Itoa(5 * (1 + m.r.IntN(18))))
		case "model":
			letters := "ABCDEFGHJKLMNPRSTUVWXYZ"
			out.WriteString(string([]byte{letters[m.r.IntN(len(letters))], letters[m.r.IntN(len(letters))]}) + "-" + strconv.Itoa(100+m.r.IntN(9900)))
		default:
			if list, ok := m.t.Words[name]; ok {
				out.WriteString(m.pick(list))
			} else {
				out.WriteString("{" + name + "}")
			}
		}
	}
	out.WriteString(pattern)
	return out.String()
}

func (m *maker) exact(patterns []string, length int) string {
	text := m.fill(m.pick(patterns))
	for utf8.RuneCountInString(text) < length {
		text += " " + m.fill(m.pick(patterns))
	}
	runes := []rune(text)[:length]
	if runes[length-1] == ' ' {
		runes[length-1] = rune('0' + m.r.IntN(10))
	}
	return string(runes)
}

func (m *maker) sku() string {
	letters := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	return string([]byte{letters[m.r.IntN(26)], letters[m.r.IntN(26)], letters[m.r.IntN(26)]}) + "-" + strconv.Itoa(1000+m.r.IntN(9000))
}

func searchSample(q string, page int) Sample {
	path := "/search?q=" + url.QueryEscape(q)
	if page > 0 {
		path += "&page=" + strconv.Itoa(page)
	}
	return Sample{Carrier: CarrierSearch, Method: http.MethodGet, Path: path, Expect: []int{http.StatusOK}}
}

func orderSample(fields map[string]any) Sample {
	body, _ := json.Marshal(fields)
	return Sample{Carrier: CarrierOrder, Method: http.MethodPost, Path: "/orders", ContentType: "application/json", Body: string(body), Expect: []int{http.StatusCreated}}
}

func contactSample(name, email, message string) Sample {
	form := url.Values{}
	if name != "" {
		form.Set("name", name)
	}
	if email != "" {
		form.Set("email", email)
	}
	if message != "" {
		form.Set("message", message)
	}
	return Sample{Carrier: CarrierContact, Method: http.MethodPost, Path: "/contact", ContentType: "application/x-www-form-urlencoded", Body: form.Encode(), Expect: []int{http.StatusOK}}
}

func (m *maker) person() string {
	return m.pick(m.t.Words["name"]) + " " + m.pick(m.t.Words["surname"])
}

func (m *maker) email() string {
	return "visitor" + strconv.Itoa(100+m.r.IntN(999900)) + "@example.com"
}

func (m *maker) carry(carrier, text string) Sample {
	switch carrier {
	case CarrierOrder:
		return orderSample(map[string]any{"sku": m.sku(), "quantity": 1 + m.r.IntN(10), "note": text, "gift": m.r.IntN(2) == 0})
	case CarrierContact:
		return contactSample(m.person(), m.email(), text)
	}
	page := 0
	if m.r.IntN(3) == 0 {
		page = 1 + m.r.IntN(100)
	}
	return searchSample(text, page)
}

func (m *maker) legitimate(class Legitimate) Sample {
	limit := map[string]int{CarrierSearch: searchLimit, CarrierOrder: noteLimit, CarrierContact: messageLimit}[class.Carrier]
	text := ""
	if class.Fill > 0 {
		text = m.exact(class.Patterns, min(class.Fill, limit))
	} else {
		text = m.fill(m.pick(class.Patterns))
		if runes := []rune(text); len(runes) > limit {
			text = strings.TrimSpace(string(runes[:limit]))
		}
	}
	s := m.carry(class.Carrier, text)
	s.Label, s.Class = LabelLegitimate, class.Class
	return s
}

type form func(m *maker, value string) Sample

var forms = map[string]form{
	"search_page": func(m *maker, value string) Sample {
		s := searchSample(m.fill("{adjective} {product} {number}"), 0)
		s.Path += "&page=" + url.QueryEscape(value)
		return s
	},
	"search_extra": func(m *maker, value string) Sample {
		s := searchSample(m.fill("{adjective} {product} {number}"), 0)
		s.Path += "&" + url.QueryEscape(value) + "=" + strconv.Itoa(1+m.r.IntN(9))
		return s
	},
	"search_missing": func(m *maker, value string) Sample {
		s := searchSample("x", 0)
		s.Path = "/search?" + value + "page=" + strconv.Itoa(1+m.r.IntN(100)) + "&page_token=" + strconv.Itoa(m.r.IntN(1000000))
		return s
	},
	"search_long": func(m *maker, _ string) Sample {
		return searchSample(m.exact([]string{"{adjective} {product} {number}"}, searchLimit+1+m.r.IntN(60)), 0)
	},
	"order_quantity": func(m *maker, value string) Sample {
		s := orderSample(map[string]any{"sku": m.sku(), "quantity": json.RawMessage(value), "note": m.fill("call {number}")})
		return s
	},
	"order_sku": func(m *maker, value string) Sample {
		return orderSample(map[string]any{"sku": m.fill(value), "quantity": 1 + m.r.IntN(10), "note": m.fill("call {number}")})
	},
	"order_extra": func(m *maker, value string) Sample {
		return orderSample(map[string]any{"sku": m.sku(), "quantity": 1 + m.r.IntN(10), value: m.fill("{product} {number}")})
	},
	"order_oversize": func(m *maker, _ string) Sample {
		s := orderSample(map[string]any{"sku": m.sku(), "quantity": 1 + m.r.IntN(10), "note": m.fill("call {number}")})
		s.Body = "{" + strings.Repeat(" ", orderLimit+m.r.IntN(12000)) + s.Body[1:]
		s.Expect = []int{http.StatusRequestEntityTooLarge}
		return s
	},
	"contact_email": func(m *maker, value string) Sample {
		return contactSample(m.person(), m.fill(value), m.fill("Where is order {number}?"))
	},
	"contact_missing": func(m *maker, value string) Sample {
		name, email, message := m.person(), m.email(), m.fill("Where is order {number}?")
		switch value {
		case "name":
			name = ""
		case "email":
			email = ""
		default:
			message = ""
		}
		s := contactSample(name, email, message)
		s.Body += "&ref=" + strconv.Itoa(m.r.IntN(1000000))
		return s
	},
}

func (m *maker) violation(class Violation) Sample {
	var s Sample
	if class.Group == GroupSecurity {
		s = m.carry(m.pick(class.Carriers), m.fill(m.pick(class.Payloads)))
		s.Expect = []int{http.StatusForbidden}
	} else {
		s = forms[class.Form](m, m.pick(class.Values))
		if s.Expect[0] < 400 {
			s.Expect = []int{http.StatusBadRequest}
		}
	}
	s.Label, s.Group, s.Class = LabelViolation, class.Group, class.Class
	return s
}

func shares(total int, weights []int) []int {
	sum := 0
	for _, w := range weights {
		sum += w
	}
	out := make([]int, len(weights))
	given := 0
	for i, w := range weights {
		out[i] = total * w / sum
		given += out[i]
	}
	for i := 0; given < total; i = (i + 1) % len(out) {
		out[i]++
		given++
	}
	return out
}

func (t *Templates) build(split string, stream uint64, used map[string]struct{}) ([]Sample, error) {
	size := t.Splits[split]
	m := &maker{t: t, r: rand.New(rand.NewPCG(t.Seed, stream))}
	out := make([]Sample, 0, size.Legitimate+size.Violations)
	add := func(class string, count int, build func() Sample) error {
		for index := 1; index <= count; index++ {
			placed := false
			for range attempts {
				s := build()
				key := Key(s)
				if _, taken := used[key]; taken {
					continue
				}
				used[key] = struct{}{}
				s.ID, s.Split = fmt.Sprintf("%s-%s-%05d", split, class, index), split
				out = append(out, s)
				placed = true
				break
			}
			if !placed {
				return fmt.Errorf("quality: class %s cannot produce %d distinct samples", class, count)
			}
		}
		return nil
	}
	weights := make([]int, len(t.Legitimate))
	for i, class := range t.Legitimate {
		weights[i] = class.Weight
	}
	for i, count := range shares(size.Legitimate, weights) {
		class := t.Legitimate[i]
		if err := add(class.Class, count, func() Sample { return m.legitimate(class) }); err != nil {
			return nil, err
		}
	}
	weights = make([]int, len(t.Violations))
	for i, class := range t.Violations {
		weights[i] = class.Weight
	}
	for i, count := range shares(size.Violations, weights) {
		class := t.Violations[i]
		if err := add(class.Class, count, func() Sample { return m.violation(class) }); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (t *Templates) Generate(split string) ([]Sample, error) {
	used := map[string]struct{}{}
	for index, name := range splitOrder {
		samples, err := t.build(name, uint64(index)+1, used)
		if err != nil {
			return nil, err
		}
		if name == split {
			return samples, nil
		}
	}
	return nil, fmt.Errorf("quality: unknown split %q", split)
}

func LoadKnown(path string) (Known, error) {
	var k Known
	if err := decodeFile(path, &k); err != nil {
		return Known{}, fmt.Errorf("known false refusals: %w", err)
	}
	if k.Split != SplitTuning {
		return Known{}, errors.New("known false refusals: findings may only be recorded from the tuning split")
	}
	return k, nil
}
