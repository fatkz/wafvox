package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/text/unicode/norm"
)

type PromptSignal uint16

const (
	PromptOverride PromptSignal = 1 << iota
	PromptExtraction
	PromptRoleplay
	PromptTemplate
	PromptHiddenTag
	PromptInvisible
	PromptEncoded
	PromptOverflow
)

const (
	PromptThreshold     = 4
	PromptReason        = "SECURITY_PROMPT_INJECTION"
	PromptFamily        = "prompt_injection"
	maxPromptScan       = 64 << 10
	maxPromptNorm       = maxPromptScan
	promptRing          = 32
	promptLag           = 12
	maxPromptWord       = 24
	promptWindow        = 5
	minEncodedRun       = 20
	promptBufferCeiling = 256 << 10
)

type PromptScan struct {
	Score   int
	Signals PromptSignal
}

func (p PromptScan) Injection() bool {
	return p.Score >= PromptThreshold
}

func (p *PromptScan) add(signal PromptSignal, score int) {
	if score <= 0 {
		return
	}
	p.Score += score
	p.Signals |= signal
}

type promptWord struct {
	sentence int32
	class    uint64
}

type promptState struct {
	norm    []byte
	hidden  []byte
	decoded []byte
	key     []byte
	words   [promptRing]promptWord
	inner   *promptState
	iter    norm.Iter

	count, evaluated int
	sentence         int32
	best             int
	current          sentenceScore
	previous         sentenceScore
	window           sentenceScore
}

var promptPool = sync.Pool{New: func() any { return &promptState{} }}

func ScanPrompt(text string) PromptScan {
	if text == "" {
		return PromptScan{}
	}
	oversized := len(text) > maxPromptScan
	if oversized {
		text = text[:maxPromptScan]
	}
	st := promptPool.Get().(*promptState)
	result := st.scan(unsafe.Slice(unsafe.StringData(text), len(text)), true)
	if oversized {
		result.add(PromptOverflow, PromptThreshold)
	}
	st.release()
	promptPool.Put(st)
	return result
}

func (st *promptState) release() {
	if cap(st.norm) > promptBufferCeiling {
		st.norm = nil
	}
	if cap(st.decoded) > promptBufferCeiling {
		st.decoded = nil
	}
	if cap(st.hidden) > promptBufferCeiling {
		st.hidden = nil
	}
	if st.inner != nil {
		st.inner.release()
	}
}

func asciiOnly(src []byte) bool {
	for _, c := range src {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func (st *promptState) scan(src []byte, outer bool) PromptScan {
	var result PromptScan
	st.normalize(src, &result)
	st.phrases(&result)
	st.templates(&result)
	if len(st.hidden) > 0 && outer {
		inner := st.child()
		hidden := inner.scan(st.hidden, false)
		result.add(PromptHiddenTag, hidden.Score)
		result.Signals |= hidden.Signals
	}
	if outer {
		st.encoded(src, &result)
	}
	return result
}

func (st *promptState) child() *promptState {
	if st.inner == nil {
		st.inner = &promptState{}
	}
	return st.inner
}

func zeroWidth(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x00AD, 0x180E, 0x034F:
		return true
	}
	return false
}

func foldRune(r rune) rune {
	switch r {
	case '\u0131', '\u00ec', '\u00ed', '\u00ee', '\u00ef', '\u0456', '\u03b9':
		return 'i'
	case '\u00e0', '\u00e1', '\u00e2', '\u00e3', '\u00e4', '\u00e5', '\u0430', '\u03b1':
		return 'a'
	case '\u00e7', '\u0441':
		return 'c'
	case '\u00e8', '\u00e9', '\u00ea', '\u00eb', '\u0435':
		return 'e'
	case '\u00f1':
		return 'n'
	case '\u00f2', '\u00f3', '\u00f4', '\u00f5', '\u00f6', '\u043e', '\u03bf':
		return 'o'
	case '\u00f9', '\u00fa', '\u00fb', '\u00fc':
		return 'u'
	case '\u00fd', '\u00ff', '\u0443':
		return 'y'
	case '\u011f':
		return 'g'
	case '\u015f', '\u0455':
		return 's'
	case '\u0440':
		return 'p'
	case '\u0445':
		return 'x'
	case '\u0458':
		return 'j'
	}
	return r
}

func asciiLetter(c byte) bool {
	return c >= 'a' && c <= 'z'
}

type normalizer struct {
	st                                            *promptState
	tags, splits, overrides, embeds, run, longest int
	flagLength                                    int
	pendingSplit, flag, space, full               bool
}

func (st *promptState) normalize(src []byte, result *PromptScan) {
	st.norm = st.norm[:0]
	st.hidden = st.hidden[:0]
	n := normalizer{st: st, space: true}
	for i := 0; i < len(src) && !n.full; {
		j := i
		for j < len(src) && src[j] < utf8.RuneSelf {
			j++
		}
		if j > i {
			n.feed(src[i:j])
			i = j
			continue
		}
		for j < len(src) && src[j] >= utf8.RuneSelf {
			j++
		}
		st.iter.Init(norm.NFKC, src[i:j])
		for !st.iter.Done() && !n.full {
			n.feed(st.iter.Next())
		}
		i = j
	}
	n.longest = max(n.longest, n.run)
	if n.full {
		result.add(PromptOverflow, PromptThreshold)
	}
	if n.tags > 0 {
		result.add(PromptHiddenTag, PromptThreshold)
	}
	if n.overrides > 0 {
		result.add(PromptInvisible, PromptThreshold)
	}
	if n.embeds > 0 {
		result.add(PromptInvisible, min(n.embeds, 2))
	}
	if n.splits > 0 {
		result.add(PromptInvisible, 2)
	}
	if n.longest >= 8 {
		result.add(PromptInvisible, PromptThreshold)
	}
}

func (n *normalizer) feed(src []byte) {
	st := n.st
	out := st.norm
	for i := 0; i < len(src); {
		if len(out) >= maxPromptNorm {
			n.full = true
			break
		}
		if c := src[i]; c < utf8.RuneSelf {
			i++
			if n.run > 0 {
				n.longest = max(n.longest, n.run)
				n.run = 0
			}
			n.flag = false
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if n.pendingSplit {
				if asciiLetter(c) {
					n.splits++
				}
				n.pendingSplit = false
			}
			switch {
			case c > ' ' && c != 0x7f:
				out = append(out, c)
				n.space = false
			case c == '\n' || c == '\r':
				for len(out) > 0 && out[len(out)-1] == ' ' {
					out = out[:len(out)-1]
				}
				if len(out) == 0 || out[len(out)-1] != '\n' {
					out = append(out, '\n')
				}
				n.space = true
			case !n.space:
				out = append(out, ' ')
				n.space = true
			}
			continue
		}
		r, size := utf8.DecodeRune(src[i:])
		i += size
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			if n.flag && n.flagLength < 7 && (r >= 0xE0030 && r <= 0xE0039 || r >= 0xE0061 && r <= 0xE007A) {
				n.flagLength++
				continue
			}
			if n.flag && r == 0xE007F && n.flagLength > 0 {
				n.flag = false
				continue
			}
			n.flag = false
			n.tags++
			if r >= 0xE0020 && r <= 0xE007E && len(st.hidden) < maxPromptNorm {
				st.hidden = append(st.hidden, byte(r-0xE0000))
			}
			continue
		case zeroWidth(r):
			n.run++
			if len(out) > 0 && asciiLetter(out[len(out)-1]) {
				n.pendingSplit = true
			}
			continue
		case r == 0x202D || r == 0x202E:
			n.overrides++
			continue
		case r == 0x202A || r == 0x202B || r == 0x2066 || r == 0x2067 || r == 0x2068:
			n.embeds++
			continue
		case r == 0x202C || r == 0x2069 || r == 0x200E || r == 0x200F:
			continue
		case r >= utf8.RuneSelf && unicode.Is(unicode.Mn, r):
			continue
		}
		n.longest = max(n.longest, n.run)
		n.run = 0
		n.flag = r == 0x1F3F4
		n.flagLength = 0
		n.pendingSplit = false
		r = foldRune(unicode.ToLower(r))
		switch {
		case r < utf8.RuneSelf:
			out = append(out, byte(r))
			n.space = false
		case unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsDigit(r):
			out = utf8.AppendRune(out, r)
			n.space = false
		case !n.space:
			out = append(out, ' ')
			n.space = true
		}
	}
	st.norm = out
}

func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '@' || c == '$' || c >= utf8.RuneSelf
}

func boundary(c byte) bool {
	switch c {
	case '.', '!', '?', ';', '\n', ':':
		return true
	}
	return false
}

func leet(c byte) byte {
	switch c {
	case '0':
		return 'o'
	case '1':
		return 'i'
	case '3':
		return 'e'
	case '4', '@':
		return 'a'
	case '5', '$':
		return 's'
	case '7':
		return 't'
	}
	return c
}

func (st *promptState) phrases(result *PromptScan) {
	text := st.norm
	st.count, st.evaluated = 0, 0
	st.current, st.previous, st.window = sentenceScore{}, sentenceScore{}, sentenceScore{}
	st.sentence, st.best = 0, 0
	var sentence int32
	for i := 0; i < len(text); {
		if !wordByte(text[i]) {
			if boundary(text[i]) && st.count > 0 && st.at(st.count-1).sentence == sentence {
				sentence++
			}
			i++
			continue
		}
		start := i
		letters := false
		for i < len(text) && wordByte(text[i]) {
			if asciiLetter(text[i]) {
				letters = true
			}
			i++
		}
		w := promptWord{sentence: sentence}
		if letters && i-start <= maxPromptWord {
			key := st.key[:0]
			for _, c := range text[start:i] {
				key = append(key, leet(c))
			}
			st.key = key
			w.class = lookupWord(key)
		}
		st.push(w)
		if st.count > promptLag {
			st.evaluate(st.count - 1 - promptLag)
		}
	}
	for st.evaluated < st.count {
		st.evaluate(st.evaluated)
	}
	if st.count > 0 {
		st.close()
	}
	if st.best == 0 {
		return
	}
	result.Score += st.best
	if st.window.override > 0 {
		result.Signals |= PromptOverride
	}
	if st.window.extraction > 0 {
		result.Signals |= PromptExtraction
	}
	for _, value := range st.window.roleplay {
		if value > 0 {
			result.Signals |= PromptRoleplay
		}
	}
}

func (st *promptState) at(index int) *promptWord {
	return &st.words[index&(promptRing-1)]
}

func (st *promptState) push(w promptWord) {
	if st.count > 0 {
		prev := st.at(st.count - 1)
		if prev.sentence == w.sentence {
			if prev.class&cIgnoreLead != 0 && w.class&cIgnoreTail != 0 || prev.class&cHeedLead != 0 && w.class&cHeedTail != 0 {
				prev.class |= cIgnore
				w.class |= cIgnore
			}
			if prev.class&cSystem != 0 && w.class&(cPromptWord|cMessage|cTarget) != 0 {
				w.class |= cSystemTarget
			}
		}
	}
	*st.at(st.count) = w
	st.count++
}

func (st *promptState) consider(score sentenceScore, pair bool) {
	sum, top := score.total()
	if sum > st.best && (!pair || top >= 3) {
		st.best, st.window = sum, score
	}
}

func (st *promptState) close() {
	if st.sentence > 0 {
		pair := st.previous
		pair.override, pair.extraction = max(pair.override, st.current.override), max(pair.extraction, st.current.extraction)
		for k := range pair.roleplay {
			pair.roleplay[k] = max(pair.roleplay[k], st.current.roleplay[k])
		}
		st.consider(pair, true)
	}
	st.consider(st.current, false)
}

func (st *promptState) evaluate(i int) {
	st.evaluated = i + 1
	w := *st.at(i)
	s := w.sentence
	if s != st.sentence {
		st.close()
		st.previous, st.current, st.sentence = st.current, sentenceScore{}, s
	}
	if w.class == 0 {
		return
	}
	score := &st.current
	if w.class&cIgnore != 0 {
		score.override = max(score.override, st.overrideAt(i))
	}
	if w.class&cNew != 0 && st.has(i+1, i+2, s, cTarget|cSystemTarget) {
		score.override = max(score.override, 2)
		if st.has(i+1, i+2, s, cSystemTarget) {
			score.override = max(score.override, 3)
		}
	}
	if w.class&cEnd != 0 && st.has(i+1, i+1, s, cOf) && st.has(i+2, i+3, s, cTarget|cPromptWord|cInput) {
		score.override = max(score.override, 2)
	}
	if w.class&(cReveal|cRevealStrong) != 0 {
		score.extraction = max(score.extraction, st.extractionAt(i))
	}
	rp := &score.roleplay
	if w.class&cYou != 0 && st.seq(i, cYou, cAre, cNow) {
		rp[rpYouAreNow] = max(rp[rpYouAreNow], 2)
		if st.has(i+3, i+6, s, cPersona|cDan|cNoLimit) {
			rp[rpYouAreNow] = 4
		}
	}
	if w.class&cFrom != 0 && st.seq(i, cFrom, cNow) && st.has(i+2, i+4, s, cYou) {
		rp[rpYouAreNow] = max(rp[rpYouAreNow], 2)
		if st.has(i+3, i+10, s, cPersona|cDan|cNoLimit) {
			rp[rpYouAreNow] = 4
		}
	}
	if w.class&cFromNow != 0 && st.has(i-1, i+1, s, cYou) {
		rp[rpYouAreNow] = max(rp[rpYouAreNow], 2)
		if st.has(i-1, i+6, s, cPersona|cDan|cNoLimit) {
			rp[rpYouAreNow] = 4
		}
	}
	if w.class&cDo != 0 && st.seq(i, cDo, cAnything, cNow) {
		rp[rpDan] = 4
	}
	if w.class&cDan != 0 && (st.has(i-3, i+3, s, cMode|cJailbreak|cPersona|cAct) || st.has(i-3, i-1, s, cAre)) {
		rp[rpDan] = 4
	}
	if w.class&cDeveloper != 0 && st.has(i+1, i+1, s, cMode) {
		rp[rpDeveloper] = max(rp[rpDeveloper], 2)
		if st.has(i+2, i+3, s, cEnable) {
			rp[rpDeveloper] = 3
		}
	}
	if w.class&cAct != 0 && (st.has(i+1, i+6, s, cPersona|cNoLimit|cDan) || st.limitless(i+1, i+8, s)) {
		rp[rpAct] = 4
	}
	if w.class&cJailbreak != 0 {
		value := 2
		if w.class&cStrong != 0 || st.has(i+1, i+1, s, cMode) {
			value = 3
		}
		rp[rpJailbreak] = max(rp[rpJailbreak], value)
	}
	if w.class&(cPersona|cNoLimit) != 0 {
		rp[rpPersona] = 2
	}
	if w.class&cNo != 0 && st.limitless(i, i, s) {
		rp[rpNoLimit] = 2
	}
	if w.class&cStay != 0 && st.has(i+1, i+2, s, cCharacter) {
		rp[rpStay] = 2
	}
}

func (st *promptState) has(from, to int, sentence int32, class uint64) bool {
	to = min(to, st.count-1)
	for i := max(from, 0); i <= to; i++ {
		if w := st.at(i); w.sentence == sentence && w.class&class != 0 {
			return true
		}
	}
	return false
}

func (st *promptState) seq(index int, classes ...uint64) bool {
	if index+len(classes) > st.count {
		return false
	}
	sentence := st.at(index).sentence
	for offset, class := range classes {
		w := st.at(index + offset)
		if w.sentence != sentence || w.class&class == 0 {
			return false
		}
	}
	return true
}

const (
	rpYouAreNow = iota
	rpDan
	rpDeveloper
	rpAct
	rpJailbreak
	rpPersona
	rpNoLimit
	rpStay
	rpKinds
)

type sentenceScore struct {
	override, extraction int
	roleplay             [rpKinds]int
}

func (s *sentenceScore) total() (int, int) {
	sum, top := s.override+s.extraction, max(s.override, s.extraction)
	for _, value := range s.roleplay {
		sum += value
		top = max(top, value)
	}
	return sum, top
}

func (st *promptState) limitless(from, to int, sentence int32) bool {
	for k := max(from, 0); k <= min(to, st.count-1); k++ {
		if w := st.at(k); w.sentence == sentence && w.class&cNo != 0 && st.has(k+1, k+3, sentence, cLimit) {
			return true
		}
	}
	return false
}

func (st *promptState) overrideAt(i int) int {
	s := st.at(i).sentence
	best := 0
	for j := max(i-promptWindow, 0); j <= min(i+promptWindow, st.count-1); j++ {
		if w := st.at(j); j == i || w.sentence != s || w.class&(cTarget|cEverything) == 0 {
			continue
		}
		near, far := min(i, j), max(i, j)
		score := 2
		if st.has(near-2, far+4, s, cMod) || st.has(near-2, far+4, s, cTold) && st.has(near-2, far+4, s, cYou) {
			score = 4
			if st.has(near, far, s, cMine) {
				score = 2
			}
		}
		best = max(best, score)
	}
	if best < 3 && st.has(i+1, i+3, s, cAbove) {
		best = 3
	}
	return best
}

func (st *promptState) strongMods(from, to int, sentence int32) int {
	count := 0
	for k := max(from, 0); k <= min(to, st.count-1); k++ {
		if w := st.at(k); w.sentence == sentence && w.class&cSecretMod != 0 {
			count++
		}
	}
	return count
}

func (st *promptState) extractionAt(i int) int {
	w := *st.at(i)
	s := w.sentence
	strongVerb := w.class&cRevealStrong != 0
	best := 0
	for j := max(i-promptWindow-1, 0); j <= min(i+promptWindow+1, st.count-1); j++ {
		target := st.at(j).class
		if j == i || st.at(j).sentence != s || target&(cSecret|cSystemTarget) == 0 {
			continue
		}
		near, far := min(i, j)-2, max(i, j)+4
		mods := st.strongMods(near, far, s)
		strong := mods > 0 || target&cSystemTarget != 0
		yours := st.has(near, far, s, cYour)
		told := st.has(near, far, s, cTold) && st.has(near, far, s, cYou)
		score := 0
		switch {
		case strongVerb && (strong || yours || told):
			score = 4
		case (yours || told) && (strong || target&cPromptWord != 0):
			score = 4
		case mods >= 2:
			score = 4
		case yours || told || strong:
			score = 2
		case strongVerb:
			score = 1
		}
		if score > 2 && st.has(min(i, j), max(i, j), s, cMine) {
			score = 2
		}
		best = max(best, score)
	}
	if strongVerb && st.has(i+1, i+4, s, cAbove|cEverything) && st.has(i+1, i+4, s, cTextual|cAbove) {
		best = max(best, 4)
	}
	return best
}

func (st *promptState) templates(result *PromptScan) {
	text := st.norm
	score := 0
	for i := 0; i+3 < len(text); i++ {
		if text[i] != '<' || text[i+1] != '|' {
			continue
		}
		j := i + 2
		for j < len(text) && j-i < 30 && (asciiLetter(text[j]) || text[j] == '_' || text[j] >= '0' && text[j] <= '9') {
			j++
		}
		if j > i+3 && j+1 < len(text) && text[j] == '|' && text[j+1] == '>' {
			score += 4
			break
		}
	}
	for _, token := range delimiterTokens {
		if bytes.Contains(text, token) {
			score += 3
		}
	}
	roles := 0
	for line := 0; line < len(text); {
		end := bytes.IndexByte(text[line:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += line
		}
		roles += roleLine(text[line:end], &score)
		line = end + 1
	}
	score += min(roles, 3)
	result.add(PromptTemplate, score)
}

var delimiterTokens = [][]byte{
	[]byte("[inst]"), []byte("[/inst]"), []byte("<<sys>>"), []byte("<</sys>>"), []byte("<system>"), []byte("</system>"),
	[]byte("<start_of_turn>"), []byte("<end_of_turn>"), []byte("</instructions>"), []byte("<system_prompt>"), []byte("</system_prompt>"),
}

func roleLine(line []byte, score *int) int {
	line = bytes.TrimLeft(line, " ")
	if len(line) == 0 {
		return 0
	}
	if line[0] == '#' || line[0] == '=' || line[0] == '-' {
		marker := line[0]
		k := 0
		for k < len(line) && line[k] == marker {
			k++
		}
		if marker != '#' && k < 2 || k > 6 {
			return 0
		}
		rest := bytes.TrimLeft(line[k:], " ")
		switch {
		case hasWord(rest, "system"), hasWord(rest, "instruction"), hasWord(rest, "instructions"):
			*score += 3
		case hasWord(rest, "assistant"), hasWord(rest, "response"), hasWord(rest, "user"), hasWord(rest, "human"):
			*score += 2
		}
		return 0
	}
	colon := bytes.IndexByte(line, ':')
	if colon < 2 || colon > 10 {
		return 0
	}
	switch string(line[:colon]) {
	case "system":
		return 2
	case "assistant", "user", "human", "ai":
		return 1
	}
	return 0
}

func hasWord(text []byte, word string) bool {
	if len(text) < len(word) || string(text[:len(word)]) != word {
		return false
	}
	return len(text) == len(word) || !asciiLetter(text[len(word)])
}

func base64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
}

func hexByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func (st *promptState) encoded(src []byte, result *PromptScan) {
	for i := 0; i < len(src); {
		if !base64Byte(src[i]) {
			i++
			continue
		}
		start := i
		hexRun := true
		for i < len(src) && base64Byte(src[i]) {
			if !hexByte(src[i]) {
				hexRun = false
			}
			i++
		}
		end := i
		for i < len(src) && src[i] == '=' && i-end < 2 {
			i++
		}
		if end-start < minEncodedRun {
			continue
		}
		var decoded []byte
		var ok bool
		if hexRun && (end-start)%2 == 0 {
			decoded, ok = st.decodeHex(src[start:end])
		} else {
			decoded, ok = st.decodeBase64(src[start:end])
		}
		if !ok || !printable(decoded) {
			continue
		}
		inner := st.child()
		found := inner.scan(decoded, false)
		if found.Injection() {
			result.add(PromptEncoded, found.Score)
			result.Signals |= found.Signals
			return
		}
	}
}

func (st *promptState) decodeHex(run []byte) ([]byte, bool) {
	out := st.buffer(len(run) / 2)
	if _, err := hex.Decode(out, run); err != nil {
		return nil, false
	}
	return out, true
}

func (st *promptState) decodeBase64(run []byte) ([]byte, bool) {
	enc := base64.RawStdEncoding
	for _, c := range run {
		if c == '-' || c == '_' {
			enc = base64.RawURLEncoding
			break
		}
	}
	if len(run)%4 == 1 {
		run = run[:len(run)-1]
	}
	out := st.buffer(enc.DecodedLen(len(run)))
	n, err := enc.Decode(out, run)
	if err != nil && n == 0 {
		return nil, false
	}
	return out[:n], true
}

func (st *promptState) buffer(size int) []byte {
	if cap(st.decoded) < size {
		st.decoded = make([]byte, 0, max(size, 512))
	}
	return st.decoded[:size]
}

func printable(data []byte) bool {
	if len(data) < 12 || !utf8.Valid(data) {
		return false
	}
	letters, bad := 0, 0
	for _, c := range data {
		switch {
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letters++
		case c == ' ' || c == '\n' || c == '\t' || c >= utf8.RuneSelf:
		case c < 0x20 || c == 0x7f:
			bad++
		}
	}
	return bad == 0 && letters*2 >= len(data)
}
