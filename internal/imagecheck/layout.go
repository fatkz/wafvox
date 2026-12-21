package imagecheck

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
)

type layout struct {
	width       int
	height      int
	sized       bool
	end         int
	broken      bool
	unsupported bool
	canonical   bool
	embedded    bool
	orientation int
}

var pngSignature = []byte("\x89PNG\r\n\x1a\n")

func surveyPNG(data []byte) layout {
	lay := layout{canonical: true}
	pos := len(pngSignature)
	first, pixels := true, false
	for {
		if len(data)-pos < 12 {
			lay.broken = true
			return lay
		}
		size := binary.BigEndian.Uint32(data[pos:])
		if uint64(size) > uint64(len(data)-pos-12) {
			lay.broken = true
			return lay
		}
		next := pos + 12 + int(size)
		body := data[pos+8 : next-4]
		kind := string(data[pos+4 : pos+8])
		if crc32.ChecksumIEEE(data[pos+4:next-4]) != binary.BigEndian.Uint32(data[next-4:]) || first != (kind == "IHDR") {
			lay.broken = true
			return lay
		}
		first = false
		switch kind {
		case "IHDR":
			if size != 13 {
				lay.broken = true
				return lay
			}
			lay.width, lay.height, lay.sized = side(binary.BigEndian.Uint32(body)), side(binary.BigEndian.Uint32(body[4:])), true
			if body[12] != 0 {
				lay.canonical = false
			}
		case "PLTE", "tRNS":
			if pixels {
				lay.canonical = false
			}
		case "IDAT":
			pixels = true
		case "IEND":
			if size != 0 || !pixels {
				lay.broken = true
				return lay
			}
			lay.end = next
			return lay
		case "acTL", "fcTL", "fdAT":
			lay.unsupported = true
			lay.canonical = false
		default:
			lay.canonical = false
			if hasSignature(body) {
				lay.embedded = true
			}
		}
		pos = next
	}
}

func side(value uint32) int {
	if value > 1<<31-1 {
		return 1<<31 - 1
	}
	return int(value)
}

func surveyJPEG(data []byte) layout {
	lay := layout{canonical: true}
	pos := 2
	tables, framed, scans, tagged := false, false, 0, false
	for {
		if len(data)-pos < 2 || data[pos] != 0xff {
			lay.broken = true
			return lay
		}
		for data[pos+1] == 0xff {
			pos++
			if len(data)-pos < 2 {
				lay.broken = true
				return lay
			}
		}
		marker := data[pos+1]
		pos += 2
		if marker == 0xd9 {
			if !framed || scans == 0 {
				lay.broken = !lay.unsupported
			}
			lay.end = pos
			return lay
		}
		if marker <= 0x01 || marker >= 0xd0 && marker <= 0xd8 {
			lay.broken = true
			return lay
		}
		if len(data)-pos < 2 {
			lay.broken = true
			return lay
		}
		size := int(binary.BigEndian.Uint16(data[pos:]))
		if size < 2 || size > len(data)-pos {
			lay.broken = true
			return lay
		}
		body := data[pos+2 : pos+size]
		pos += size
		switch {
		case marker == 0xdb:
			tables = true
		case marker == 0xc4:
		case marker == 0xcc:
			lay.unsupported = true
			lay.canonical = false
		case marker >= 0xc0 && marker <= 0xcf && marker != 0xc8:
			if framed || len(body) < 6 {
				lay.broken = true
				return lay
			}
			framed = true
			lay.height, lay.width, lay.sized = int(binary.BigEndian.Uint16(body[1:])), int(binary.BigEndian.Uint16(body[3:])), true
			if marker > 0xc2 || body[0] != 8 || body[5] != 1 && body[5] != 3 {
				lay.unsupported = true
			}
			if marker != 0xc0 {
				lay.canonical = false
			}
		case marker == 0xda:
			if !framed || !tables {
				lay.broken = !lay.unsupported
				if lay.broken {
					return lay
				}
			}
			scans++
			if scans > 1 {
				lay.canonical = false
			}
			pos = entropyEnd(data, pos)
			if pos < 0 {
				lay.broken = true
				return lay
			}
		default:
			lay.canonical = false
			if hasSignature(body) {
				lay.embedded = true
			}
			if marker == 0xe1 && !tagged && bytes.HasPrefix(body, []byte("Exif\x00\x00")) {
				tagged = true
				lay.orientation = orientationTag(body[6:])
			}
			if marker == 0xe2 && bytes.HasPrefix(body, []byte("MPF\x00")) {
				lay.unsupported = true
			}
		}
	}
}

func entropyEnd(data []byte, pos int) int {
	for {
		at := bytes.IndexByte(data[pos:], 0xff)
		if at < 0 || pos+at+1 >= len(data) {
			return -1
		}
		pos += at
		next := data[pos+1]
		switch {
		case next == 0x00 || next >= 0xd0 && next <= 0xd7:
			pos += 2
		case next == 0xff:
			pos++
		default:
			return pos
		}
	}
}

func orientationTag(tiff []byte) int {
	if len(tiff) < 8 {
		return 0
	}
	var order binary.ByteOrder
	switch string(tiff[:4]) {
	case "II*\x00":
		order = binary.LittleEndian
	case "MM\x00*":
		order = binary.BigEndian
	default:
		return 0
	}
	offset := uint64(order.Uint32(tiff[4:]))
	if offset+2 > uint64(len(tiff)) {
		return 0
	}
	count := int(order.Uint16(tiff[offset:]))
	entries := tiff[offset+2:]
	for i := 0; i < count && len(entries) >= 12; i++ {
		if order.Uint16(entries) == 0x0112 {
			value := int(order.Uint16(entries[8:]))
			if order.Uint16(entries[2:]) != 3 || order.Uint32(entries[4:]) != 1 || value < 1 || value > 8 {
				return 0
			}
			return value
		}
		entries = entries[12:]
	}
	return 0
}
