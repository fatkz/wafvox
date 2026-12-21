package nldraft

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokKind uint8

const (
	tWord tokKind = iota
	tNum
	tQuote
	tPath
	tComma
	tColon
	tDash
	tOther
)

type token struct {
	kind  tokKind
	start int
	end   int
	base  string
	lo    string
	alt   string
	num   int64
	numOK bool
	ident bool
}

type sentence struct {
	toks []token
	end  int
}

func (t token) in(set wordSet) bool {
	switch t.kind {
	case tWord:
		return set[t.lo] || set[t.alt]
	case tComma:
		return set[","]
	case tColon:
		return set[":"]
	case tDash:
		return set["-"]
	}
	return false
}

func isDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func isLetter(r rune) bool {
	return unicode.IsLetter(r) || unicode.Is(unicode.Mn, r)
}

func isApostrophe(r rune) bool {
	return r == '\'' || r == '’' || r == 'ʼ'
}

func isDash(r rune) bool {
	return r == '-' || r == '–' || r == '—' || r == '‒' || r == '―' || r == '−' || r == '‑'
}

func isIdent(s string) bool {
	if s == "" || len(s) > 128 || s[len(s)-1] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
		if letter || i > 0 && (c >= '0' && c <= '9' || c == '-') {
			continue
		}
		return false
	}
	return true
}

func runeAt(text string, i int) (rune, int) {
	if i >= len(text) {
		return 0, 0
	}
	return utf8.DecodeRuneInString(text[i:])
}

func letters(text string, i int) int {
	for i < len(text) {
		r, size := utf8.DecodeRuneInString(text[i:])
		if !isLetter(r) {
			break
		}
		i += size
	}
	return i
}

func (l *language) suffix(text string, i int) int {
	r, size := runeAt(text, i)
	if !isApostrophe(r) {
		return i
	}
	if next, _ := runeAt(text, i+size); !unicode.IsLetter(next) {
		return i
	}
	end := letters(text, i+size)
	if l.apostrophe["*"] || l.apostrophe[l.lower(text[i+size:end], false)] {
		return end
	}
	return i
}

func closers(r rune) string {
	switch r {
	case '`':
		return "`"
	case '"':
		return "\""
	case '\'':
		return "'"
	case '“', '„', '”':
		return "”“\""
	case '‘':
		return "’'"
	case '«':
		return "»"
	}
	return ""
}

func (l *language) wordToken(text string, start, baseEnd, end int) token {
	base := text[start:baseEnd]
	return token{kind: tWord, start: start, end: end, base: base, lo: l.lower(base, false), alt: l.lower(base, true), ident: isIdent(base)}
}

func (l *language) scanWord(text string, i int) token {
	j := i
	for j < len(text) {
		r, size := utf8.DecodeRuneInString(text[j:])
		if isLetter(r) || isDigit(r) || r == '_' {
			j += size
			continue
		}
		if r == '-' || r == '/' {
			if next, _ := runeAt(text, j+size); unicode.IsLetter(next) || isDigit(next) {
				j += size
				continue
			}
		}
		break
	}
	end := l.suffix(text, j)
	if r, size := runeAt(text, j); end == j && isApostrophe(r) {
		if next, _ := runeAt(text, j+size); unicode.IsLetter(next) {
			j = letters(text, j+size)
			end = j
		}
	}
	return l.wordToken(text, i, j, end)
}

func (l *language) scanNumber(text string, i int) token {
	j := i
	if r, size := runeAt(text, j); !isDigit(r) {
		j += size
	}
	first := j
	for j < len(text) && isDigit(rune(text[j])) {
		j++
	}
	digits := text[first:j]
	ok := true
	if len(digits) <= 3 {
		for j+3 < len(text) && text[j] == l.thousands && isDigit(rune(text[j+1])) && isDigit(rune(text[j+2])) && isDigit(rune(text[j+3])) && (j+4 >= len(text) || !isDigit(rune(text[j+4]))) {
			digits += text[j+1 : j+4]
			j += 4
		}
	}
	if j+1 < len(text) && text[j] == '.' && isDigit(rune(text[j+1])) {
		ok = false
		j++
		for j < len(text) && isDigit(rune(text[j])) {
			j++
		}
	}
	var value int64
	if len(digits) > 18 {
		ok = false
	} else {
		for k := range len(digits) {
			value = value*10 + int64(digits[k]-'0')
		}
	}
	if first > i {
		value = -value
	}
	end := l.suffix(text, j)
	if end == j {
		if r, _ := runeAt(text, j); unicode.IsLetter(r) || r == '_' {
			k := j
			for k < len(text) {
				r, size := utf8.DecodeRuneInString(text[k:])
				if !isLetter(r) && !isDigit(r) && r != '_' {
					break
				}
				k += size
			}
			if !l.numberSuffix[l.lower(text[j:k], false)] && !l.numberSuffix[l.lower(text[j:k], true)] {
				return token{kind: tOther, start: i, end: k, base: text[i:k]}
			}
			end = k
		}
	}
	return token{kind: tNum, start: i, end: end, base: text[i:j], num: value, numOK: ok}
}

func (l *language) scanQuote(text string, i int, r rune, size int) (token, bool) {
	closing := closers(r)
	j := i + size
	for j < len(text) {
		c, n := utf8.DecodeRuneInString(text[j:])
		if c == '\n' || c == '\r' || j-i-size > 256 {
			return token{}, false
		}
		if strings.ContainsRune(closing, c) {
			inner := text[i+size : j]
			if strings.TrimSpace(inner) == "" {
				return token{}, false
			}
			end := l.suffix(text, j+n)
			if end == j+n {
				end = letters(text, end)
			}
			return token{kind: tQuote, start: i, end: end, base: inner, lo: l.lower(inner, false), alt: l.lower(inner, true), ident: isIdent(inner)}, true
		}
		j += n
	}
	return token{}, false
}

func scanPath(text string, i int) token {
	j := i
	for j < len(text) {
		r, size := utf8.DecodeRuneInString(text[j:])
		if unicode.IsSpace(r) {
			break
		}
		j += size
	}
	for j > i+1 {
		r, size := utf8.DecodeLastRuneInString(text[i:j])
		if !strings.ContainsRune(".,;:!?)\"'`”’»", r) {
			break
		}
		j -= size
	}
	return token{kind: tPath, start: i, end: j, base: text[i:j]}
}

func bullet(text string, i int) int {
	j := i
	for j < len(text) && isDigit(rune(text[j])) {
		j++
	}
	if j-i > 2 || j+1 >= len(text) || text[j] != '.' && text[j] != ')' || text[j+1] != ' ' && text[j+1] != '\t' {
		return i
	}
	return j + 1
}

func signed(text string, i int, cur []token) bool {
	if len(cur) > 0 && cur[len(cur)-1].kind == tNum {
		return false
	}
	if i == 0 {
		return true
	}
	prev, _ := utf8.DecodeLastRuneInString(text[:i])
	return unicode.IsSpace(prev)
}

func trimBullets(toks []token) []token {
	for len(toks) > 0 {
		t := toks[0]
		if t.kind == tDash || t.kind == tOther && (t.base == "*" || t.base == "•" || t.base == "·") {
			toks = toks[1:]
			continue
		}
		break
	}
	return toks
}

func (l *language) lex(text string) []sentence {
	var out []sentence
	var cur []token
	lineStart := true
	flush := func(end int) {
		if cur = trimBullets(cur); len(cur) > 0 {
			out = append(out, sentence{toks: cur, end: max(end, cur[len(cur)-1].end)})
		}
		cur = nil
	}
	i := 0
	for i < len(text) {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == '\n' || r == '\r' {
			flush(0)
			lineStart = true
			i += size
			continue
		}
		if unicode.IsSpace(r) {
			i += size
			continue
		}
		atLine := lineStart
		lineStart = false
		next, _ := runeAt(text, i+size)
		switch {
		case r == '.' || r == '!' || r == '?' || r == ';' || r == '…':
			flush(i + size)
			i += size
		case isDigit(r) || (r == '-' || r == '−') && isDigit(next) && signed(text, i, cur):
			if atLine && len(cur) == 0 {
				if n := bullet(text, i); n > i {
					i = n
					continue
				}
			}
			t := l.scanNumber(text, i)
			cur = append(cur, t)
			i = t.end
		case unicode.IsLetter(r) || r == '_':
			t := l.scanWord(text, i)
			cur = append(cur, t)
			i = t.end
		case r == '/':
			t := scanPath(text, i)
			cur = append(cur, t)
			i = t.end
		case r == ',':
			cur = append(cur, token{kind: tComma, start: i, end: i + size, base: ","})
			i += size
		case r == ':':
			cur = append(cur, token{kind: tColon, start: i, end: i + size, base: ":"})
			i += size
		case closers(r) != "":
			t, ok := l.scanQuote(text, i, r, size)
			if !ok {
				t = token{kind: tOther, start: i, end: i + size, base: text[i : i+size]}
			}
			cur = append(cur, t)
			i = t.end
		case isDash(r):
			cur = append(cur, token{kind: tDash, start: i, end: i + size, base: text[i : i+size]})
			i += size
		default:
			cur = append(cur, token{kind: tOther, start: i, end: i + size, base: text[i : i+size]})
			i += size
		}
	}
	flush(0)
	return out
}
