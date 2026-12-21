package imagecheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"image"
	"image/color"
	"math/rand"
	"runtime"
	"strings"
	"testing"
)

func TestLimitsValidate(t *testing.T) {
	if err := testLimits().Validate(); err != nil {
		t.Fatalf("valid limits rejected: %v", err)
	}
	cases := map[string]func(*Limits){
		"zero bytes":        func(l *Limits) { l.MaxBytes = 0 },
		"negative bytes":    func(l *Limits) { l.MaxBytes = -1 },
		"huge bytes":        func(l *Limits) { l.MaxBytes = 1 << 40 },
		"zero pixels":       func(l *Limits) { l.MaxPixels = 0 },
		"huge pixels":       func(l *Limits) { l.MaxPixels = 1 << 40 },
		"zero width":        func(l *Limits) { l.MaxWidth = 0 },
		"huge width":        func(l *Limits) { l.MaxWidth = 70000 },
		"zero height":       func(l *Limits) { l.MaxHeight = 0 },
		"huge height":       func(l *Limits) { l.MaxHeight = 70000 },
		"no types":          func(l *Limits) { l.Types = nil },
		"unknown type":      func(l *Limits) { l.Types = []string{TypePNG, "image/gif"} },
		"duplicate type":    func(l *Limits) { l.Types = []string{TypePNG, TypePNG} },
		"upper case type":   func(l *Limits) { l.Types = []string{"IMAGE/PNG"} },
		"parameter in type": func(l *Limits) { l.Types = []string{"image/png; q=1"} },
	}
	for name, mutate := range cases {
		limits := testLimits()
		mutate(&limits)
		if err := limits.Validate(); err == nil {
			t.Errorf("%s: invalid limits accepted", name)
		}
	}
	limits := testLimits()
	limits.MaxWidth = 0
	if _, err := Inspect("photo.png", TypePNG, encodePNG(t, gradient(8, 8)), limits); err == nil {
		t.Fatal("inspect accepted invalid limits")
	}
}

func TestProblemCatalogue(t *testing.T) {
	want := map[string]string{
		CodeFileTooLarge:          ClassValidation,
		CodeFileEmpty:             ClassValidation,
		CodeFileNameInvalid:       ClassValidation,
		CodeFileTypeNotAllowed:    ClassValidation,
		CodeFileTypeMismatch:      ClassValidation,
		CodeFileDisguised:         ClassSecurity,
		CodeFilePixelsExceeded:    ClassValidation,
		CodeFileDecodeFailed:      ClassValidation,
		CodeFileTrailingData:      ClassSecurity,
		CodeFileFormatUnsupported: ClassValidation,
		CodeFileTimeout:           ClassValidation,
		CodeFileProcessingFailed:  ClassValidation,
	}
	for code, class := range want {
		got, ok := Classify(code)
		if !ok || got != class {
			t.Errorf("classify %s = %q %v, want %q", code, got, ok, class)
		}
	}
	if class, ok := Classify("FILE_UNKNOWN"); ok || class != "" {
		t.Errorf("unknown code classified as %q", class)
	}
	problem := &Problem{Code: CodeFileEmpty, Class: ClassValidation}
	if !strings.Contains(problem.Error(), CodeFileEmpty) {
		t.Errorf("problem message %q does not name the code", problem.Error())
	}
}

func TestInspectReencodesPNG(t *testing.T) {
	source := gradient(40, 24)
	data := encodePNG(t, source)
	result := requireAccepted(t, "photo.png", TypePNG, data, testLimits())
	if result.Type != TypePNG || result.Width != 40 || result.Height != 24 {
		t.Fatalf("result %s %dx%d, want image/png 40x24", result.Type, result.Width, result.Height)
	}
	sum := sha256.Sum256(result.Data)
	if result.Digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest %q does not match the returned data", result.Digest)
	}
	if &result.Data[0] == &data[0] {
		t.Fatal("result shares memory with the input")
	}
	requireSamePixels(t, source, decodePNG(t, result.Data))
}

func TestInspectReencodesJPEG(t *testing.T) {
	source := gradient(64, 48)
	data := encodeJPEG(t, source, 95)
	result := requireAccepted(t, "photo.JPG", "image/jpeg", data, testLimits())
	if result.Type != TypeJPEG || result.Width != 64 || result.Height != 48 {
		t.Fatalf("result %s %dx%d, want image/jpeg 64x48", result.Type, result.Width, result.Height)
	}
	sum := sha256.Sum256(result.Data)
	if result.Digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest %q does not match the returned data", result.Digest)
	}
	mean, worst := pixelDistance(t, decodeJPEG(t, data), decodeJPEG(t, result.Data))
	if mean > 2 || worst > 16 {
		t.Fatalf("pixel distance mean %.2f worst %d exceeds the tolerance", mean, worst)
	}
}

func TestInspectKeepsGreyJPEGGrey(t *testing.T) {
	source := image.NewGray(image.Rect(0, 0, 32, 32))
	for i := range source.Pix {
		source.Pix[i] = uint8(60 + i%32*4)
	}
	result := requireAccepted(t, "grey.jpeg", TypeJPEG, encodeJPEG(t, source, 95), testLimits())
	if _, ok := decodeJPEG(t, result.Data).(*image.Gray); !ok {
		t.Fatal("grey input was not written as a single component image")
	}
}

func TestInspectSizeRules(t *testing.T) {
	data := encodePNG(t, gradient(16, 16))
	_, err := Inspect("photo.png", TypePNG, nil, testLimits())
	requireProblem(t, err, CodeFileEmpty, ClassValidation)
	_, err = Inspect("photo.png", TypePNG, []byte{}, testLimits())
	requireProblem(t, err, CodeFileEmpty, ClassValidation)
	limits := testLimits()
	limits.MaxBytes = int64(len(data)) - 1
	_, err = Inspect("photo.png", TypePNG, data, limits)
	requireProblem(t, err, CodeFileTooLarge, ClassValidation)
	limits.MaxBytes = int64(len(data))
	requireAccepted(t, "photo.png", TypePNG, data, limits)
}

func TestInspectFilenameRules(t *testing.T) {
	data := encodePNG(t, gradient(16, 16))
	accepted := []string{
		"photo.png",
		"PHOTO.PNG",
		"summer 2024.png",
		"Screenshot 2024-01-01 at 10.30.15.png",
		"r\u00e9sum\u00e9.png",
		strings.Repeat("a", 251) + ".png",
	}
	for _, name := range accepted {
		if _, err := Inspect(name, TypePNG, data, testLimits()); err != nil {
			t.Errorf("name %q rejected: %v", name, err)
		}
	}
	invalid := []string{
		"",
		".png",
		"photo",
		"photo.",
		"photo.png.",
		"photo.png ",
		" photo.png",
		"photo.png.php",
		"photo.php.png",
		"photo.phtml.png",
		"photo.asp;.png",
		"dir/photo.png",
		"dir\\photo.png",
		"..\\photo.png",
		"../photo.png",
		"c:photo.png",
		"photo\x00.png",
		"photo.php\x00.png",
		"photo\n.png",
		"photo\x7f.png",
		"photo\u202egnp.png",
		"photo\xff.png",
		strings.Repeat("a", 252) + ".png",
	}
	for _, name := range invalid {
		_, err := Inspect(name, TypePNG, data, testLimits())
		if err == nil {
			t.Errorf("name %q accepted", name)
			continue
		}
		requireProblem(t, err, CodeFileNameInvalid, ClassValidation)
	}
	refused := []string{"photo.gif", "photo.php", "photo.svg", "photo.html", "photo.jpe", "photo.png2"}
	for _, name := range refused {
		_, err := Inspect(name, TypePNG, data, testLimits())
		if err == nil {
			t.Errorf("name %q accepted", name)
			continue
		}
		requireProblem(t, err, CodeFileTypeNotAllowed, ClassValidation)
	}
}

func TestInspectDeclaredTypeRules(t *testing.T) {
	data := encodePNG(t, gradient(16, 16))
	for _, declared := range []string{"image/png", "image/png; charset=binary", " IMAGE/PNG ", "image/PNG;q=1"} {
		if _, err := Inspect("photo.png", declared, data, testLimits()); err != nil {
			t.Errorf("declared type %q rejected: %v", declared, err)
		}
	}
	for _, declared := range []string{"", ";", "image/gif", "image/jpg", "image/x-png", "application/octet-stream", "text/html", "image/png,image/jpeg", "image/svg+xml"} {
		_, err := Inspect("photo.png", declared, data, testLimits())
		if err == nil {
			t.Errorf("declared type %q accepted", declared)
			continue
		}
		requireProblem(t, err, CodeFileTypeNotAllowed, ClassValidation)
	}
}

func TestInspectHonoursAllowedTypes(t *testing.T) {
	limits := testLimits()
	limits.Types = []string{TypePNG}
	jpegData := encodeJPEG(t, gradient(16, 16), 90)
	_, err := Inspect("photo.jpg", TypeJPEG, jpegData, limits)
	requireProblem(t, err, CodeFileTypeNotAllowed, ClassValidation)
	_, err = Inspect("photo.png", TypeJPEG, jpegData, limits)
	requireProblem(t, err, CodeFileTypeNotAllowed, ClassValidation)
	requireAccepted(t, "photo.png", TypePNG, encodePNG(t, gradient(16, 16)), limits)
}

func TestInspectTypeMismatchIsAValidationProblemUnlessTheContentIsActive(t *testing.T) {
	pngData := encodePNG(t, gradient(16, 16))
	jpegData := encodeJPEG(t, gradient(16, 16), 90)
	cases := []struct {
		name, declared string
		data           []byte
	}{
		{"photo.png", TypeJPEG, pngData},
		{"photo.jpg", TypePNG, pngData},
		{"photo.jpg", TypeJPEG, pngData},
		{"photo.png", TypePNG, jpegData},
		{"photo.jpeg", TypePNG, jpegData},
		{"photo.png", TypePNG, []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;")},
		{"photo.png", TypePNG, []byte("plain text pretending to be an image")},
		{"photo.png", TypePNG, []byte("RIFF\x24\x00\x00\x00WEBPVP8 ")},
		{"photo.png", TypePNG, []byte("\x89PNG")},
		{"photo.jpg", TypeJPEG, []byte{0xff, 0xd8}},
	}
	for _, tc := range cases {
		_, err := Inspect(tc.name, tc.declared, tc.data, testLimits())
		if err == nil {
			t.Errorf("%s declared %s accepted", tc.name, tc.declared)
			continue
		}
		requireProblem(t, err, CodeFileTypeMismatch, ClassValidation)
	}
	active := [][]byte{
		[]byte("%PDF-1.7 not an image at all"),
		[]byte("<?php system($_GET[0]); ?>"),
		[]byte("GIF89a<script>alert(1)</script>"),
		[]byte("#!/bin/sh\nid\n"),
		[]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00"),
		[]byte("<!DOCTYPE html><html><body></body></html>"),
	}
	for _, data := range active {
		_, err := Inspect("photo.png", TypePNG, data, testLimits())
		if err == nil {
			t.Errorf("active content %q accepted", data)
			continue
		}
		requireProblem(t, err, CodeFileDisguised, ClassSecurity)
	}
}

func TestInspectPixelLimits(t *testing.T) {
	data := encodePNG(t, gradient(40, 20))
	limits := testLimits()
	limits.MaxWidth = 39
	_, err := Inspect("photo.png", TypePNG, data, limits)
	requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)
	limits = testLimits()
	limits.MaxHeight = 19
	_, err = Inspect("photo.png", TypePNG, data, limits)
	requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)
	limits = testLimits()
	limits.MaxPixels = 799
	_, err = Inspect("photo.png", TypePNG, data, limits)
	requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)
	limits.MaxPixels = 800
	limits.MaxWidth = 40
	limits.MaxHeight = 20
	requireAccepted(t, "photo.png", TypePNG, data, limits)

	jpegData := encodeJPEG(t, gradient(40, 20), 90)
	limits = testLimits()
	limits.MaxPixels = 799
	_, err = Inspect("photo.jpg", TypeJPEG, jpegData, limits)
	requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)

	zeroWidth := patchPNGHeader(data, 0, []byte{0, 0, 0, 0})
	_, err = Inspect("photo.png", TypePNG, zeroWidth, testLimits())
	requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)
	zeroHeight := patchPNGHeader(data, 4, []byte{0, 0, 0, 0})
	_, err = Inspect("photo.png", TypePNG, zeroHeight, testLimits())
	requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)

	frame := jpegFrameOffset(t, jpegData)
	zeroJPEG := append([]byte{}, jpegData...)
	copy(zeroJPEG[frame+5:], []byte{0, 0})
	_, err = Inspect("photo.jpg", TypeJPEG, zeroJPEG, testLimits())
	requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)
}

func TestInspectChecksDimensionsBeforeAllocatingPixels(t *testing.T) {
	limits := Limits{MaxBytes: 1 << 20, MaxPixels: 1 << 28, MaxWidth: 65535, MaxHeight: 65535, Types: []string{TypeJPEG, TypePNG}}
	limits.MaxPixels = 1 << 20
	hugePNG := patchPNGHeader(encodePNG(t, gradient(16, 16)), 0, []byte{0, 0, 0xea, 0x60, 0, 0, 0xea, 0x60})
	hugeJPEG := encodeJPEG(t, gradient(16, 16), 90)
	copy(hugeJPEG[jpegFrameOffset(t, hugeJPEG)+5:], []byte{0xff, 0xff, 0xff, 0xff})
	overflowPNG := patchPNGHeader(encodePNG(t, gradient(16, 16)), 0, []byte{0x7f, 0xff, 0xff, 0xff, 0x7f, 0xff, 0xff, 0xff})
	cases := []struct {
		name, declared string
		data           []byte
	}{
		{"huge.png", TypePNG, hugePNG},
		{"huge.jpg", TypeJPEG, hugeJPEG},
		{"overflow.png", TypePNG, overflowPNG},
	}
	for _, tc := range cases {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := Inspect(tc.name, tc.declared, tc.data, limits)
		runtime.ReadMemStats(&after)
		requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)
		if grown := after.TotalAlloc - before.TotalAlloc; grown > 1<<20 {
			t.Errorf("%s: %d bytes allocated before the dimensions were refused", tc.name, grown)
		}
	}
}

func TestInspectDecodeFailures(t *testing.T) {
	pngData := encodePNG(t, gradient(48, 48))
	jpegData := encodeJPEG(t, gradient(48, 48), 90)
	type sample struct {
		label, name, declared string
		data                  []byte
	}
	var samples []sample
	for _, cut := range []int{8, 20, 33, 40, len(pngData) / 2, len(pngData) - 12, len(pngData) - 4, len(pngData) - 1} {
		samples = append(samples, sample{"truncated png", "photo.png", TypePNG, pngData[:cut]})
	}
	for _, cut := range []int{3, 4, 30, jpegFrameOffset(t, jpegData) + 4, jpegScanOffset(t, jpegData) + 5, len(jpegData) / 2, len(jpegData) - 20, len(jpegData) - 2, len(jpegData) - 1} {
		samples = append(samples, sample{"truncated jpeg", "photo.jpg", TypeJPEG, jpegData[:cut]})
	}
	at, size := pngIDATRange(t, pngData)
	badCRC := append([]byte{}, pngData...)
	badCRC[at+8+size] ^= 0x55
	samples = append(samples, sample{"png bad crc", "photo.png", TypePNG, badCRC})
	headerCRC := append([]byte{}, pngData...)
	headerCRC[30] ^= 0x01
	samples = append(samples, sample{"png bad header crc", "photo.png", TypePNG, headerCRC})
	badStream := append([]byte{}, pngData...)
	for i := at + 8 + size/2; i < at+8+size/2+6; i++ {
		badStream[i] ^= 0xa5
	}
	binary.BigEndian.PutUint32(badStream[at+8+size:], crc32.ChecksumIEEE(badStream[at+4:at+8+size]))
	samples = append(samples, sample{"png corrupt stream", "photo.png", TypePNG, badStream})
	badAdler := append([]byte{}, pngData...)
	badAdler[at+8+size-1] ^= 0x01
	binary.BigEndian.PutUint32(badAdler[at+8+size:], crc32.ChecksumIEEE(badAdler[at+4:at+8+size]))
	samples = append(samples, sample{"png bad stream checksum", "photo.png", TypePNG, badAdler})
	noEnd := append([]byte{}, pngData[:len(pngData)-12]...)
	samples = append(samples, sample{"png without end chunk", "photo.png", TypePNG, noEnd})
	scan := jpegScanOffset(t, jpegData)
	badEntropy := append([]byte{}, jpegData...)
	for i := scan + 8; i+1 < len(badEntropy)-2 && i < scan+72; i += 2 {
		badEntropy[i], badEntropy[i+1] = 0xff, 0x00
	}
	samples = append(samples, sample{"jpeg corrupt entropy data", "photo.jpg", TypeJPEG, badEntropy})
	noTables := append([]byte{}, jpegData[:2]...)
	noTables = append(noTables, jpegData[jpegFrameOffset(t, jpegData):]...)
	samples = append(samples, sample{"jpeg without quantisation tables", "photo.jpg", TypeJPEG, noTables})
	frame := jpegFrameOffset(t, jpegData)
	gap := append([]byte{}, jpegData[:frame]...)
	gap = append(gap, 0x00, 0x00, 0x00)
	gap = append(gap, jpegData[frame:]...)
	samples = append(samples, sample{"jpeg with bytes between segments", "photo.jpg", TypeJPEG, gap})
	for _, s := range samples {
		_, err := Inspect(s.name, s.declared, s.data, testLimits())
		if err == nil {
			t.Errorf("%s (%d bytes) accepted", s.label, len(s.data))
			continue
		}
		requireProblem(t, err, CodeFileDecodeFailed, ClassValidation)
	}
}

func TestInspectTrailingDataIsSecurity(t *testing.T) {
	pngData := encodePNG(t, gradient(32, 32))
	jpegData := encodeJPEG(t, gradient(32, 32), 90)
	archive := []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00")
	archive = append(archive, make([]byte, 40)...)
	type sample struct {
		label, name, declared string
		data                  []byte
	}
	samples := []sample{
		{"png with one trailing byte", "photo.png", TypePNG, append(append([]byte{}, pngData...), 0)},
		{"png with trailing newline", "photo.png", TypePNG, append(append([]byte{}, pngData...), '\n')},
		{"png with appended archive", "photo.png", TypePNG, append(append([]byte{}, pngData...), archive...)},
		{"png with appended page", "photo.png", TypePNG, append(append([]byte{}, pngData...), "<html><body>hello</body></html>"...)},
		{"png with appended png", "photo.png", TypePNG, append(append([]byte{}, pngData...), pngData...)},
		{"jpeg with one trailing byte", "photo.jpg", TypeJPEG, append(append([]byte{}, jpegData...), 0)},
		{"jpeg with appended archive", "photo.jpg", TypeJPEG, append(append([]byte{}, jpegData...), archive...)},
		{"jpeg with appended script", "photo.jpg", TypeJPEG, append(append([]byte{}, jpegData...), "<script>alert(1)</script>"...)},
		{"jpeg with appended jpeg", "photo.jpg", TypeJPEG, append(append([]byte{}, jpegData...), jpegData...)},
		{"png text chunk with script", "photo.png", TypePNG, insertAfterIHDR(pngData, pngChunk("tEXt", []byte("Comment\x00<ScRiPt>alert(1)</script>")))},
		{"png text chunk with page", "photo.png", TypePNG, insertAfterIHDR(pngData, pngChunk("tEXt", []byte("Comment\x00<!DOCTYPE html><html>")))},
		{"png text chunk with server script", "photo.png", TypePNG, insertAfterIHDR(pngData, pngChunk("tEXt", []byte("Comment\x00<?php echo 1; ?>")))},
		{"png private chunk with archive", "photo.png", TypePNG, insertBeforeIEND(pngData, pngChunk("zpAy", archive))},
		{"png private chunk with png", "photo.png", TypePNG, insertBeforeIEND(pngData, pngChunk("dpNg", pngData))},
		{"png private chunk with document", "photo.png", TypePNG, insertBeforeIEND(pngData, pngChunk("dpDf", []byte("%PDF-1.7\n1 0 obj")))},
		{"jpeg comment with server script", "photo.jpg", TypeJPEG, insertAfterSOI(jpegData, jpegSegment(0xfe, []byte("<?PHP system('id'); ?>")))},
		{"jpeg comment with frame", "photo.jpg", TypeJPEG, insertAfterSOI(jpegData, jpegSegment(0xfe, []byte("<iframe src=x>")))},
		{"jpeg application segment with archive", "photo.jpg", TypeJPEG, insertAfterSOI(jpegData, jpegSegment(0xe5, archive))},
		{"jpeg application segment with png", "photo.jpg", TypeJPEG, insertAfterSOI(jpegData, jpegSegment(0xe5, pngData))},
		{"jpeg comment with shell script", "photo.jpg", TypeJPEG, insertAfterSOI(jpegData, jpegSegment(0xfe, []byte("#!/bin/sh\nid\n")))},
	}
	for _, s := range samples {
		_, err := Inspect(s.name, s.declared, s.data, testLimits())
		if err == nil {
			t.Errorf("%s accepted", s.label)
			continue
		}
		requireProblem(t, err, CodeFileTrailingData, ClassSecurity)
	}
}

func TestInspectUnsupportedFormats(t *testing.T) {
	pngData := encodePNG(t, gradient(32, 32))
	jpegData := encodeJPEG(t, gradient(32, 32), 90)
	frame := jpegFrameOffset(t, jpegData)
	animated := insertAfterIHDR(pngData, pngChunk("acTL", []byte{0, 0, 0, 2, 0, 0, 0, 0}))
	deepJPEG := append([]byte{}, jpegData...)
	deepJPEG[frame+4] = 12
	losslessJPEG := append([]byte{}, jpegData...)
	losslessJPEG[frame+1] = 0xc3
	arithmeticJPEG := append([]byte{}, jpegData...)
	arithmeticJPEG[frame+1] = 0xc9
	fourChannel := []byte{0xff, 0xd8}
	fourChannel = append(fourChannel, jpegSegment(0xc0, []byte{8, 0, 16, 0, 16, 4, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0, 4, 0x11, 0})...)
	fourChannel = append(fourChannel, 0xff, 0xd9)
	multiPicture := insertAfterSOI(jpegData, jpegSegment(0xe2, []byte("MPF\x00MM\x00*\x00\x00\x00\x08")))
	type sample struct {
		label, name, declared string
		data                  []byte
	}
	samples := []sample{
		{"animated png", "photo.png", TypePNG, animated},
		{"twelve bit jpeg", "photo.jpg", TypeJPEG, deepJPEG},
		{"lossless jpeg", "photo.jpg", TypeJPEG, losslessJPEG},
		{"arithmetic coded jpeg", "photo.jpg", TypeJPEG, arithmeticJPEG},
		{"four channel jpeg", "photo.jpg", TypeJPEG, fourChannel},
		{"multi picture jpeg", "photo.jpg", TypeJPEG, multiPicture},
	}
	for _, s := range samples {
		_, err := Inspect(s.name, s.declared, s.data, testLimits())
		if err == nil {
			t.Errorf("%s accepted", s.label)
			continue
		}
		requireProblem(t, err, CodeFileFormatUnsupported, ClassValidation)
	}
}

func TestInspectConvertsInterlacedPNG(t *testing.T) {
	source := gradient(19, 13)
	data := interlacedPNG(t, source)
	if data[28] != 1 {
		t.Fatal("test image is not interlaced")
	}
	result := requireAccepted(t, "photo.png", TypePNG, data, testLimits())
	if result.Data[28] != 0 {
		t.Fatal("output is still interlaced")
	}
	requireSamePixels(t, source, decodePNG(t, result.Data))
}

func TestInspectStripsPNGMetadata(t *testing.T) {
	source := gradient(32, 32)
	data := encodePNG(t, source)
	data = insertAfterIHDR(data, pngChunk("tEXt", []byte("Comment\x00"+plantedMarker)))
	data = insertAfterIHDR(data, pngChunk("iTXt", []byte("XML:com.adobe.xmp\x00\x00\x00\x00\x00"+plantedMarker)))
	data = insertAfterIHDR(data, pngChunk("eXIf", []byte("MM\x00*\x00\x00\x00\x08\x00\x00"+plantedMarker)))
	data = insertAfterIHDR(data, pngChunk("gAMA", []byte{0, 0, 0xb1, 0x8f}))
	data = insertAfterIHDR(data, pngChunk("pHYs", []byte{0, 0, 0x0b, 0x13, 0, 0, 0x0b, 0x13, 1}))
	data = insertBeforeIEND(data, pngChunk("tIME", []byte{7, 0xe8, 1, 1, 0, 0, 0}))
	data = insertBeforeIEND(data, pngChunk("prVt", []byte(plantedMarker)))
	if bytes.Count(data, []byte(plantedMarker)) != 4 {
		t.Fatal("test image does not carry the planted marker")
	}
	result := requireAccepted(t, "photo.png", TypePNG, data, testLimits())
	if bytes.Contains(result.Data, []byte(plantedMarker)) {
		t.Fatal("planted marker survived in the output")
	}
	for _, kind := range pngChunkKinds(t, result.Data) {
		switch kind {
		case "IHDR", "PLTE", "tRNS", "IDAT", "IEND":
		default:
			t.Fatalf("output carries chunk %s", kind)
		}
	}
	requireSamePixels(t, source, decodePNG(t, result.Data))
}

func TestInspectStripsJPEGMetadata(t *testing.T) {
	source := gradient(64, 48)
	clean := encodeJPEG(t, source, 95)
	data := insertAfterSOI(clean, jpegSegment(0xfe, []byte(plantedMarker)))
	data = insertAfterSOI(data, jpegSegment(0xe2, []byte("ICC_PROFILE\x00\x01\x01"+plantedMarker)))
	data = insertAfterSOI(data, jpegSegment(0xe1, []byte("http://ns.adobe.com/xap/1.0/\x00<x:xmpmeta>"+plantedMarker+"</x:xmpmeta>")))
	exif := []byte("Exif\x00\x00MM\x00*\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00" + plantedMarker)
	data = insertAfterSOI(data, jpegSegment(0xe1, exif))
	data = insertAfterSOI(data, jpegSegment(0xe0, []byte("JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")))
	if bytes.Count(data, []byte(plantedMarker)) != 4 {
		t.Fatal("test image does not carry the planted marker")
	}
	result := requireAccepted(t, "photo.jpg", TypeJPEG, data, testLimits())
	if bytes.Contains(result.Data, []byte(plantedMarker)) {
		t.Fatal("planted marker survived in the output")
	}
	for _, marker := range jpegMarkers(t, result.Data) {
		switch marker {
		case 0xdb, 0xc0, 0xc4, 0xda:
		default:
			t.Fatalf("output carries segment %#x", marker)
		}
	}
	mean, worst := pixelDistance(t, decodeJPEG(t, clean), decodeJPEG(t, result.Data))
	if mean > 2 || worst > 16 {
		t.Fatalf("pixel distance mean %.2f worst %d exceeds the tolerance", mean, worst)
	}
}

func TestInspectKeepsPNGColourModels(t *testing.T) {
	grey := image.NewGray(image.Rect(0, 0, 9, 7))
	for i := range grey.Pix {
		grey.Pix[i] = uint8(i * 3)
	}
	deepGrey := image.NewGray16(image.Rect(0, 0, 9, 7))
	for i := range deepGrey.Pix {
		deepGrey.Pix[i] = uint8(i * 5)
	}
	translucent := image.NewNRGBA(image.Rect(0, 0, 9, 7))
	for i := range translucent.Pix {
		translucent.Pix[i] = uint8(i * 7)
	}
	deep := image.NewNRGBA64(image.Rect(0, 0, 9, 7))
	for i := range deep.Pix {
		deep.Pix[i] = uint8(i * 11)
	}
	opaqueDeep := image.NewRGBA64(image.Rect(0, 0, 9, 7))
	for i := range opaqueDeep.Pix {
		opaqueDeep.Pix[i] = uint8(i * 13)
		if i%8 >= 6 {
			opaqueDeep.Pix[i] = 0xff
		}
	}
	palette := color.Palette{color.NRGBA{0, 0, 0, 0}, color.NRGBA{255, 0, 0, 255}, color.NRGBA{0, 255, 0, 128}, color.NRGBA{0, 0, 255, 255}, color.NRGBA{250, 250, 250, 255}}
	indexed := image.NewPaletted(image.Rect(0, 0, 9, 7), palette)
	for i := range indexed.Pix {
		indexed.Pix[i] = uint8(i % len(palette))
	}
	images := map[string]image.Image{"grey": grey, "deep grey": deepGrey, "translucent": translucent, "deep": deep, "opaque deep": opaqueDeep, "indexed": indexed, "opaque": gradient(9, 7)}
	for label, source := range images {
		input := encodePNG(t, source)
		result, err := Inspect("photo.png", TypePNG, input, testLimits())
		if err != nil {
			t.Errorf("%s rejected: %v", label, err)
			continue
		}
		requireSamePixels(t, decodePNG(t, input), decodePNG(t, result.Data))
	}
}

func TestInspectAppliesJPEGOrientation(t *testing.T) {
	red, green, blue, white := color.NRGBA{200, 30, 30, 255}, color.NRGBA{30, 180, 30, 255}, color.NRGBA{30, 30, 200, 255}, color.NRGBA{240, 240, 240, 255}
	source := image.NewNRGBA(image.Rect(0, 0, 64, 32))
	for y := 0; y < 32; y++ {
		for x := 0; x < 64; x++ {
			c := red
			switch {
			case x >= 32 && y < 16:
				c = green
			case x < 32 && y >= 16:
				c = blue
			case x >= 32 && y >= 16:
				c = white
			}
			source.SetNRGBA(x, y, c)
		}
	}
	plain := encodeJPEG(t, source, 95)
	want := map[int][4]color.NRGBA{
		1: {red, green, blue, white},
		2: {green, red, white, blue},
		3: {white, blue, green, red},
		4: {blue, white, red, green},
		5: {red, blue, green, white},
		6: {blue, red, white, green},
		7: {white, green, blue, red},
		8: {green, white, red, blue},
	}
	for orientation := 1; orientation <= 8; orientation++ {
		data := insertAfterSOI(plain, exifOrientation(orientation))
		result, err := Inspect("photo.jpg", TypeJPEG, data, testLimits())
		if err != nil {
			t.Errorf("orientation %d rejected: %v", orientation, err)
			continue
		}
		wantW, wantH := 64, 32
		if orientation >= 5 {
			wantW, wantH = 32, 64
		}
		if result.Width != wantW || result.Height != wantH {
			t.Errorf("orientation %d gives %dx%d, want %dx%d", orientation, result.Width, result.Height, wantW, wantH)
			continue
		}
		img := decodeJPEG(t, result.Data)
		if img.Bounds().Dx() != wantW || img.Bounds().Dy() != wantH {
			t.Errorf("orientation %d output is %v", orientation, img.Bounds())
			continue
		}
		corners := [4]image.Point{{4, 4}, {wantW - 5, 4}, {4, wantH - 5}, {wantW - 5, wantH - 5}}
		for i, corner := range corners {
			r, g, b, _ := img.At(corner.X, corner.Y).RGBA()
			expected := want[orientation][i]
			for _, pair := range [][2]int{{int(r >> 8), int(expected.R)}, {int(g >> 8), int(expected.G)}, {int(b >> 8), int(expected.B)}} {
				if diff := pair[0] - pair[1]; diff > 24 || diff < -24 {
					t.Errorf("orientation %d corner %d is %d %d %d, want %v", orientation, i, r>>8, g>>8, b>>8, expected)
					break
				}
			}
		}
	}
	limits := testLimits()
	limits.MaxWidth = 64
	limits.MaxHeight = 32
	requireAccepted(t, "photo.jpg", TypeJPEG, insertAfterSOI(plain, exifOrientation(3)), limits)
	_, err := Inspect("photo.jpg", TypeJPEG, insertAfterSOI(plain, exifOrientation(6)), limits)
	requireProblem(t, err, CodeFilePixelsExceeded, ClassValidation)
}

func TestInspectOutputNeverCarriesScriptFromPixels(t *testing.T) {
	payloads := []string{"<script>alert(1)</script>", "<?php system($_GET[0]); ?>", "<html><body onload=alert(1)>"}
	for seed, payload := range payloads {
		source := image.NewNRGBA(image.Rect(0, 0, 64, 64))
		rng := rand.New(rand.NewSource(int64(seed) + 1))
		rng.Read(source.Pix)
		copy(source.Pix[64*4*20+17:], payload)
		result, err := Inspect("photo.png", TypePNG, encodePNG(t, source), testLimits())
		if err != nil {
			requireProblem(t, err, CodeFileTrailingData, ClassSecurity)
			continue
		}
		if bytes.Contains(bytes.ToLower(result.Data), []byte(strings.ToLower(payload[:6]))) {
			t.Errorf("payload %q reached the output", payload)
		}
	}
}

func TestProbe(t *testing.T) {
	pngResult := requireAccepted(t, "photo.png", TypePNG, encodePNG(t, gradient(21, 17)), testLimits())
	header, err := Probe(pngResult.Data)
	if err != nil || header != (Header{Type: TypePNG, Width: 21, Height: 17}) {
		t.Fatalf("probe png = %+v %v", header, err)
	}
	jpegResult := requireAccepted(t, "photo.jpg", TypeJPEG, encodeJPEG(t, gradient(21, 17), 80), testLimits())
	header, err = Probe(jpegResult.Data)
	if err != nil || header != (Header{Type: TypeJPEG, Width: 21, Height: 17}) {
		t.Fatalf("probe jpeg = %+v %v", header, err)
	}
	refused := map[string][]byte{
		"empty":                  nil,
		"text":                   []byte("not an image"),
		"png with trailing byte": append(append([]byte{}, pngResult.Data...), 0),
		"png with text chunk":    insertAfterIHDR(pngResult.Data, pngChunk("tEXt", []byte("Comment\x00hello"))),
		"png with script":        insertAfterIHDR(pngResult.Data, pngChunk("tEXt", []byte("Comment\x00<script>"))),
		"truncated png":          pngResult.Data[:len(pngResult.Data)-5],
		"interlaced png":         interlacedPNG(t, gradient(8, 8)),
		"jpeg with trailing":     append(append([]byte{}, jpegResult.Data...), 0),
		"jpeg with comment":      insertAfterSOI(jpegResult.Data, jpegSegment(0xfe, []byte("hello"))),
		"jpeg with application":  insertAfterSOI(jpegResult.Data, jpegSegment(0xe1, []byte("Exif\x00\x00"))),
		"truncated jpeg":         jpegResult.Data[:len(jpegResult.Data)-2],
	}
	for label, data := range refused {
		if header, err := Probe(data); err == nil {
			t.Errorf("%s probed as %+v", label, header)
		}
	}
}

func FuzzInspect(f *testing.F) {
	pngData := encodePNG(f, gradient(12, 9))
	jpegData := encodeJPEG(f, gradient(12, 9), 90)
	f.Add("photo.png", TypePNG, pngData)
	f.Add("photo.jpg", TypeJPEG, jpegData)
	f.Add("photo.png", TypePNG, interlacedPNG(f, gradient(9, 9)))
	f.Add("photo.jpg", TypeJPEG, insertAfterSOI(jpegData, exifOrientation(6)))
	f.Add("photo.png", TypePNG, pngData[:len(pngData)/2])
	f.Add("photo.jpg", TypeJPEG, jpegData[:len(jpegData)/2])
	f.Add("photo.png.php", "text/html", []byte("<?php echo 1; ?>"))
	limits := Limits{MaxBytes: 1 << 16, MaxPixels: 1 << 14, MaxWidth: 256, MaxHeight: 256, Types: []string{TypeJPEG, TypePNG}}
	f.Fuzz(func(t *testing.T, name, declared string, data []byte) {
		result, err := Inspect(name, declared, data, limits)
		if err != nil {
			var problem *Problem
			requireProblemType(t, err, &problem)
			return
		}
		header, err := Probe(result.Data)
		if err != nil {
			t.Fatalf("accepted output fails the probe: %v", err)
		}
		if header.Type != result.Type || header.Width != result.Width || header.Height != result.Height {
			t.Fatalf("probe %+v disagrees with result %s %dx%d", header, result.Type, result.Width, result.Height)
		}
		if int64(result.Width)*int64(result.Height) > limits.MaxPixels || result.Width > limits.MaxWidth || result.Height > limits.MaxHeight {
			t.Fatalf("result %dx%d exceeds the limits", result.Width, result.Height)
		}
	})
}

func TestInspectRefusesPayloadSurvivingReencoding(t *testing.T) {
	palette := make(color.Palette, 256)
	for i := range palette {
		palette[i] = color.NRGBA{R: uint8(i), G: uint8(255 - i), B: uint8(i * 7), A: 255}
	}
	archive := "PK\x03\x04\x14\x00\x00\x00\x08\x00payload"
	for seed, payload := range []string{"<script>alert(1)</script>", "<?php system($_GET[0]); ?>", "<html><body onload=alert(1)>", archive} {
		source := image.NewPaletted(image.Rect(0, 0, 64, 64), palette)
		rand.New(rand.NewSource(int64(seed) + 11)).Read(source.Pix)
		for i, c := range source.Pix {
			if c == '<' || c == 'P' {
				source.Pix[i] = 0
			}
		}
		copy(source.Pix[64*20+17:], payload)
		input := encodePNG(t, source)
		if !bytes.Contains(input, []byte(payload)) {
			t.Fatalf("test image does not carry payload %q in its pixel data", payload)
		}
		requireSamePixels(t, source, decodePNG(t, input))
		_, err := Inspect("photo.png", TypePNG, input, testLimits())
		if err == nil {
			t.Errorf("payload %q written to the output", payload)
			continue
		}
		requireProblem(t, err, CodeFileTrailingData, ClassSecurity)
	}
}

func TestInspectAppliesOrientationToGreyJPEG(t *testing.T) {
	source := image.NewGray(image.Rect(0, 0, 48, 24))
	for y := 0; y < 24; y++ {
		for x := 0; x < 48; x++ {
			source.Pix[y*source.Stride+x] = 40
			if x < 24 && y >= 12 {
				source.Pix[y*source.Stride+x] = 220
			}
		}
	}
	data := insertAfterSOI(encodeJPEG(t, source, 95), exifOrientation(6))
	result := requireAccepted(t, "photo.jpg", TypeJPEG, data, testLimits())
	if result.Width != 24 || result.Height != 48 {
		t.Fatalf("rotated size %dx%d, want 24x48", result.Width, result.Height)
	}
	img, ok := decodeJPEG(t, result.Data).(*image.Gray)
	if !ok {
		t.Fatal("rotated grey image is not grey")
	}
	if bright, dark := img.GrayAt(4, 4).Y, img.GrayAt(20, 44).Y; bright < 190 || dark > 70 {
		t.Fatalf("rotated corners are %d and %d, want bright then dark", bright, dark)
	}
}
