package imagecheck

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

const plantedMarker = "wafvox-planted-marker-51c2"

func testLimits() Limits {
	return Limits{MaxBytes: 1 << 20, MaxPixels: 1 << 20, MaxWidth: 2048, MaxHeight: 2048, Types: []string{TypeJPEG, TypePNG}}
}

func gradient(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(40 + 150*x/w), G: uint8(60 + 120*y/h), B: uint8(90 + 60*(x+y)/(w+h)), A: 255})
		}
	}
	return img
}

func encodePNG(t testing.TB, img image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func encodeJPEG(t testing.TB, img image.Image, quality int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func pngChunk(kind string, payload []byte) []byte {
	out := make([]byte, 0, len(payload)+12)
	out = binary.BigEndian.AppendUint32(out, uint32(len(payload)))
	out = append(out, kind...)
	out = append(out, payload...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

func insertAfterIHDR(data, chunk []byte) []byte {
	out := append([]byte{}, data[:33]...)
	out = append(out, chunk...)
	return append(out, data[33:]...)
}

func insertBeforeIEND(data, chunk []byte) []byte {
	out := append([]byte{}, data[:len(data)-12]...)
	out = append(out, chunk...)
	return append(out, data[len(data)-12:]...)
}

func patchPNGHeader(data []byte, offset int, value []byte) []byte {
	out := append([]byte{}, data...)
	copy(out[16+offset:], value)
	binary.BigEndian.PutUint32(out[29:], crc32.ChecksumIEEE(out[12:29]))
	return out
}

func pngIDATRange(t testing.TB, data []byte) (int, int) {
	t.Helper()
	pos := 8
	for pos+12 <= len(data) {
		size := int(binary.BigEndian.Uint32(data[pos:]))
		if string(data[pos+4:pos+8]) == "IDAT" {
			return pos, size
		}
		pos += 12 + size
	}
	t.Fatal("no IDAT chunk")
	return 0, 0
}

func pngChunkKinds(t testing.TB, data []byte) []string {
	t.Helper()
	var kinds []string
	pos := 8
	for pos+12 <= len(data) {
		size := int(binary.BigEndian.Uint32(data[pos:]))
		kinds = append(kinds, string(data[pos+4:pos+8]))
		pos += 12 + size
	}
	if pos != len(data) {
		t.Fatalf("png chunks end at %d of %d", pos, len(data))
	}
	return kinds
}

func jpegSegment(marker byte, payload []byte) []byte {
	out := []byte{0xff, marker}
	out = binary.BigEndian.AppendUint16(out, uint16(len(payload)+2))
	return append(out, payload...)
}

func insertAfterSOI(data, segment []byte) []byte {
	out := append([]byte{}, data[:2]...)
	out = append(out, segment...)
	return append(out, data[2:]...)
}

func jpegFrameOffset(t testing.TB, data []byte) int {
	t.Helper()
	at := bytes.Index(data, []byte{0xff, 0xc0})
	if at < 0 {
		t.Fatal("no baseline frame header")
	}
	return at
}

func jpegScanOffset(t testing.TB, data []byte) int {
	t.Helper()
	at := bytes.Index(data, []byte{0xff, 0xda})
	if at < 0 {
		t.Fatal("no scan header")
	}
	return at + 2 + int(binary.BigEndian.Uint16(data[at+2:]))
}

func jpegMarkers(t testing.TB, data []byte) []byte {
	t.Helper()
	var markers []byte
	pos := 2
	for pos+4 <= len(data) {
		if data[pos] != 0xff {
			t.Fatalf("no marker at %d", pos)
		}
		marker := data[pos+1]
		markers = append(markers, marker)
		pos += 2 + int(binary.BigEndian.Uint16(data[pos+2:]))
		if marker == 0xda {
			break
		}
	}
	return markers
}

func exifOrientation(value int) []byte {
	payload := []byte("Exif\x00\x00MM\x00*\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01")
	payload = append(payload, 0, byte(value), 0, 0, 0, 0, 0, 0)
	return jpegSegment(0xe1, payload)
}

func interlacedPNG(t testing.TB, img *image.NRGBA) []byte {
	t.Helper()
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	startX := []int{0, 4, 0, 2, 0, 1, 0}
	startY := []int{0, 0, 4, 0, 2, 0, 1}
	stepX := []int{8, 8, 4, 4, 2, 2, 1}
	stepY := []int{8, 8, 8, 4, 4, 2, 2}
	var raw bytes.Buffer
	for pass := 0; pass < 7; pass++ {
		if startX[pass] >= w {
			continue
		}
		for y := startY[pass]; y < h; y += stepY[pass] {
			raw.WriteByte(0)
			for x := startX[pass]; x < w; x += stepX[pass] {
				c := img.NRGBAAt(x, y)
				raw.Write([]byte{c.R, c.G, c.B})
			}
		}
	}
	var packed bytes.Buffer
	zw := zlib.NewWriter(&packed)
	if _, err := zw.Write(raw.Bytes()); err != nil {
		t.Fatalf("compress: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("compress: %v", err)
	}
	header := make([]byte, 0, 13)
	header = binary.BigEndian.AppendUint32(header, uint32(w))
	header = binary.BigEndian.AppendUint32(header, uint32(h))
	header = append(header, 8, 2, 0, 0, 1)
	out := []byte("\x89PNG\r\n\x1a\n")
	out = append(out, pngChunk("IHDR", header)...)
	out = append(out, pngChunk("IDAT", packed.Bytes())...)
	return append(out, pngChunk("IEND", nil)...)
}

func decodePNG(t testing.TB, data []byte) image.Image {
	t.Helper()
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode png: %v", err)
	}
	return img
}

func decodeJPEG(t testing.TB, data []byte) image.Image {
	t.Helper()
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode jpeg: %v", err)
	}
	return img
}

func requireSamePixels(t testing.TB, want, got image.Image) {
	t.Helper()
	if want.Bounds().Size() != got.Bounds().Size() {
		t.Fatalf("size %v, want %v", got.Bounds().Size(), want.Bounds().Size())
	}
	size := want.Bounds().Size()
	for y := 0; y < size.Y; y++ {
		for x := 0; x < size.X; x++ {
			wr, wg, wb, wa := want.At(want.Bounds().Min.X+x, want.Bounds().Min.Y+y).RGBA()
			gr, gg, gb, ga := got.At(got.Bounds().Min.X+x, got.Bounds().Min.Y+y).RGBA()
			if wr != gr || wg != gg || wb != gb || wa != ga {
				t.Fatalf("pixel %d,%d is %d %d %d %d, want %d %d %d %d", x, y, gr, gg, gb, ga, wr, wg, wb, wa)
			}
		}
	}
}

func pixelDistance(t testing.TB, want, got image.Image) (float64, int) {
	t.Helper()
	if want.Bounds().Size() != got.Bounds().Size() {
		t.Fatalf("size %v, want %v", got.Bounds().Size(), want.Bounds().Size())
	}
	size := want.Bounds().Size()
	total, worst := 0, 0
	for y := 0; y < size.Y; y++ {
		for x := 0; x < size.X; x++ {
			wr, wg, wb, _ := want.At(want.Bounds().Min.X+x, want.Bounds().Min.Y+y).RGBA()
			gr, gg, gb, _ := got.At(got.Bounds().Min.X+x, got.Bounds().Min.Y+y).RGBA()
			for _, pair := range [][2]uint32{{wr, gr}, {wg, gg}, {wb, gb}} {
				diff := int(pair[0]>>8) - int(pair[1]>>8)
				if diff < 0 {
					diff = -diff
				}
				total += diff
				if diff > worst {
					worst = diff
				}
			}
		}
	}
	return float64(total) / float64(size.X*size.Y*3), worst
}

func requireProblem(t testing.TB, err error, code, class string) {
	t.Helper()
	var problem *Problem
	if !errors.As(err, &problem) {
		t.Fatalf("error %v is not a problem, want %s", err, code)
	}
	if problem.Code != code || problem.Class != class {
		t.Fatalf("problem %s (%s), want %s (%s)", problem.Code, problem.Class, code, class)
	}
	if problem.Error() == "" {
		t.Fatalf("problem %s has an empty message", code)
	}
}

func requireAccepted(t testing.TB, name, declared string, data []byte, limits Limits) Result {
	t.Helper()
	result, err := Inspect(name, declared, data, limits)
	if err != nil {
		t.Fatalf("inspect %q: %v", name, err)
	}
	if len(result.Data) == 0 {
		t.Fatalf("inspect %q returned no data", name)
	}
	return result
}

func requireProblemType(t testing.TB, err error, problem **Problem) {
	t.Helper()
	if !errors.As(err, problem) {
		t.Fatalf("error %v is not a problem", err)
	}
	class, ok := Classify((*problem).Code)
	if !ok || class != (*problem).Class {
		t.Fatalf("problem %s (%s) is not in the catalogue", (*problem).Code, (*problem).Class)
	}
}
