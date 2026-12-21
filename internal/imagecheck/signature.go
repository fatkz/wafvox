package imagecheck

import "bytes"

var signatureLeads = []byte{'<', 'P', 0x89, 'G', '%', 'R', '7', 0x7f, '#'}

var markupTags = []string{"script", "html", "iframe", "frameset", "object", "embed", "applet"}

var archiveMethods = []uint16{0, 8, 9, 12, 14, 93, 95, 98, 99}

var activeLeads = []byte{'<', 'P', '%', 'R', '7', 0x7f, '#'}

func hasSignature(data []byte) bool {
	return scan(data, signatureLeads)
}

func scan(data []byte, leads []byte) bool {
	for _, lead := range leads {
		rest := data
		for {
			at := bytes.IndexByte(rest, lead)
			if at < 0 {
				break
			}
			rest = rest[at:]
			if signatureAt(rest) {
				return true
			}
			rest = rest[1:]
		}
	}
	return false
}

func signatureAt(b []byte) bool {
	switch b[0] {
	case '<':
		return markupAt(b[1:])
	case 'P':
		return archiveAt(b)
	case 0x89:
		return bytes.HasPrefix(b, pngSignature)
	case 'G':
		return bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a"))
	case '%':
		return len(b) >= 6 && bytes.HasPrefix(b, []byte("%PDF-")) && b[5] >= '0' && b[5] <= '9'
	case 'R':
		return bytes.HasPrefix(b, []byte("Rar!\x1a\x07"))
	case '7':
		return bytes.HasPrefix(b, []byte("7z\xbc\xaf\x27\x1c"))
	case 0x7f:
		return len(b) >= 7 && bytes.HasPrefix(b, []byte("\x7fELF")) && (b[4] == 1 || b[4] == 2) && (b[5] == 1 || b[5] == 2) && b[6] == 1
	case '#':
		return bytes.HasPrefix(b, []byte("#!/bin/")) || bytes.HasPrefix(b, []byte("#!/usr/"))
	}
	return false
}

func markupAt(b []byte) bool {
	for _, tag := range markupTags {
		if foldPrefix(b, tag) && len(b) > len(tag) {
			switch b[len(tag)] {
			case '>', '/', ' ', '\t', '\n', '\r', '\f':
				return true
			}
		}
	}
	return foldPrefix(b, "?php") && len(b) > 4 && blank(b[4]) || foldPrefix(b, "!doctype") && len(b) > 8 && blank(b[8])
}

func archiveAt(b []byte) bool {
	if len(b) >= 10 && b[1] == 'K' && b[2] == 3 && b[3] == 4 && b[4] < 64 && b[5] == 0 {
		method := uint16(b[8]) | uint16(b[9])<<8
		for _, known := range archiveMethods {
			if method == known {
				return true
			}
		}
	}
	return len(b) >= 8 && b[1] == 'K' && b[2] == 5 && b[3] == 6 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0
}

func foldPrefix(b []byte, word string) bool {
	if len(b) < len(word) {
		return false
	}
	for i := 0; i < len(word); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != word[i] {
			return false
		}
	}
	return true
}

func blank(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
