package stage10

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"image"
	"image/jpeg"
	"image/png"
	"net/http"
	"testing"

	"wafcore/tests/kit"
)

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestValidPNGReachesTheOriginReEncodedWithoutItsMetadata(t *testing.T) {
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		picture := gradient(64, 48)
		sent := annotatedPNG(t, picture)
		if !bytes.Contains(sent, []byte(hiddenNote)) {
			t.Fatal("test image does not carry the comment")
		}
		reply := c.upload("Blue lamp", "holiday photo.png", "image/png", sent)
		var made struct {
			SHA256 string `json:"sha256"`
			Width  int    `json:"width"`
			Height int    `json:"height"`
			Format string `json:"format"`
		}
		kit.JSON(t, reply, &made)
		if reply.Status != http.StatusCreated || made.Width != 64 || made.Height != 48 || made.Format != "png" {
			t.Fatalf("upload answer: %d %s", reply.Status, reply.Body)
		}
		if made.SHA256 == digest(sent) {
			t.Fatal("the origin received the client's own bytes")
		}
		received := kit.ShopLastUpload(t)
		if bytes.Contains(received, []byte(hiddenNote)) || bytes.Contains(received, []byte("tEXt")) {
			t.Fatal("metadata of the client's file reached the origin")
		}
		decoded, err := png.Decode(bytes.NewReader(received))
		if err != nil {
			t.Fatalf("the origin received a file that does not decode: %v", err)
		}
		for y := range 48 {
			for x := range 64 {
				if decoded.At(x, y) != picture.At(x, y) && func() bool {
					r1, g1, b1, a1 := decoded.At(x, y).RGBA()
					r2, g2, b2, a2 := picture.At(x, y).RGBA()
					return r1 != r2 || g1 != g2 || b1 != b2 || a1 != a2
				}() {
					t.Fatalf("pixel %d,%d changed", x, y)
				}
			}
		}
		uploads := kit.ShopUploads(t)
		if len(uploads) != 1 || uploads[0].Title != "Blue lamp" || uploads[0].Filename != "upload.png" || uploads[0].Type != "image/png" || uploads[0].Field != "image" {
			t.Fatalf("origin upload record: %+v", uploads)
		}
		record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
		if record.RouteID != "images-v1" || record.UploadState != "clean" || record.UploadFiles != 1 || record.Applied != "allow" || record.ReasonCode != "POLICY_OK" {
			t.Fatalf("decision record: %+v", record)
		}
	})
}

func TestValidJPEGReachesTheOriginReEncodedWithoutItsMetadata(t *testing.T) {
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		sent := annotatedJPEG(t, gradient(80, 60))
		reply := c.upload("", "camera.jpg", "image/jpeg", sent)
		if reply.Status != http.StatusCreated {
			t.Fatalf("upload answer: %d %s", reply.Status, reply.Body)
		}
		received := kit.ShopLastUpload(t)
		if bytes.Equal(received, sent) || bytes.Contains(received, []byte(hiddenNote)) {
			t.Fatal("the client's own bytes or its comment reached the origin")
		}
		config, format, err := image.DecodeConfig(bytes.NewReader(received))
		if err != nil || format != "jpeg" || config.Width != 80 || config.Height != 60 {
			t.Fatalf("origin file: %v %s %dx%d", err, format, config.Width, config.Height)
		}
		if _, err := jpeg.Decode(bytes.NewReader(received)); err != nil {
			t.Fatalf("origin file does not decode: %v", err)
		}
		if uploads := kit.ShopUploads(t); len(uploads) != 1 || uploads[0].Filename != "upload.jpg" || uploads[0].Type != "image/jpeg" {
			t.Fatalf("origin upload record: %+v", uploads)
		}
	})
}

func TestCorruptAndMislabelledFilesAreRefusedAsValidationProblems(t *testing.T) {
	good := encodePNG(t, gradient(32, 32))
	cases := []struct {
		name     string
		filename string
		declared string
		data     []byte
		status   int
		code     string
	}{
		{"truncated image", "photo.png", "image/png", good[:len(good)/2], 422, "FILE_DECODE_FAILED"},
		{"flipped bytes inside the image data", "photo.png", "image/png", func() []byte {
			out := append([]byte{}, good...)
			for index := 60; index < 80 && index < len(out); index++ {
				out[index] ^= 0xff
			}
			return out
		}(), 422, "FILE_DECODE_FAILED"},
		{"plain text under an image name", "notes.png", "image/png", []byte("these are notes, not a picture"), 422, "FILE_TYPE_MISMATCH"},
		{"png content declared as jpeg", "photo.jpg", "image/jpeg", good, 422, "FILE_TYPE_MISMATCH"},
		{"header promising a huge picture", "photo.png", "image/png", resized(t, good, 30000, 30000), 422, "FILE_PIXELS_EXCEEDED"},
		{"type outside the route list", "anim.gif", "image/gif", []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"), 415, "FILE_TYPE_NOT_ALLOWED"},
		{"empty file", "photo.png", "image/png", []byte{}, 400, "FILE_EMPTY"},
	}
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		for _, tc := range cases {
			reply := c.upload("x", tc.filename, tc.declared, tc.data)
			label, code, field := problem(t, reply)
			if reply.Status != tc.status || code != tc.code || field != "body.image" || label == "forbidden" {
				t.Errorf("%s: %d %s", tc.name, reply.Status, reply.Body)
				continue
			}
			record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			if record.Origin != "validation" || record.Applied != "block" || record.ReasonCode != tc.code || record.RestrictionID != "" {
				t.Errorf("%s: decision record: %+v", tc.name, record)
			}
		}
		if seen := originUploads(t); seen != 0 {
			t.Fatalf("%d refused files reached the origin", seen)
		}
		if counter := kit.ShopCounter(t); counter.Routes["POST /images"] != 0 {
			t.Fatalf("the origin upload endpoint was called %d times", counter.Routes["POST /images"])
		}
	})
}

func TestFilesCarryingActiveContentAreRefusedAsAttacks(t *testing.T) {
	good := encodePNG(t, gradient(32, 32))
	photo := encodeJPEG(t, gradient(32, 32))
	cases := []struct {
		name     string
		filename string
		declared string
		data     []byte
	}{
		{"script appended to a png", "photo.png", "image/png", append(append([]byte{}, good...), "<script>alert(document.cookie)</script>"...)},
		{"php appended to a jpeg", "photo.jpg", "image/jpeg", append(append([]byte{}, photo...), "<?php system($_GET['c']); ?>"...)},
		{"archive appended to a png", "photo.png", "image/png", append(append([]byte{}, good...), "PK\x03\x04\x14\x00\x00\x00\x08\x00payload"...)},
		{"script that only carries an image name", "avatar.png", "image/png", []byte("<?php echo shell_exec($_GET['c']); ?>")},
		{"html page declared as an image", "page.jpg", "image/jpeg", []byte("<!DOCTYPE html><html><script>fetch('/account')</script></html>")},
	}
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		for _, tc := range cases {
			reply := c.upload("x", tc.filename, tc.declared, tc.data)
			label, code, field := problem(t, reply)
			if reply.Status != http.StatusForbidden || label != "forbidden" || code != "" || field != "" {
				t.Errorf("%s: %d %s", tc.name, reply.Status, reply.Body)
				continue
			}
			record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			if record.Origin != "security" || record.Applied != "block" || record.Field != "body.image" || record.UploadState != "refused" || (record.ReasonCode != "FILE_TRAILING_DATA" && record.ReasonCode != "FILE_CONTENT_DISGUISED") {
				t.Errorf("%s: decision record: %+v", tc.name, record)
			}
		}
		if seen := originUploads(t); seen != 0 {
			t.Fatalf("%d refused files reached the origin", seen)
		}
	})
}

func TestOversizedUploadsGetASizeAnswerAndTheClientIsNotPenalised(t *testing.T) {
	overFile := encodePNG(t, noise(1355, 1355, 7))
	overBody := encodePNG(t, noise(1700, 1700, 8))
	overEdge := bytes.Repeat([]byte("0123456789abcdef"), (18<<20)/16)
	if len(overFile) <= 5<<20 || len(overFile) >= 6<<20-4096 || len(overBody) <= 6<<20 || len(overBody) >= 16<<20 {
		t.Fatalf("test files have unexpected sizes: %d %d", len(overFile), len(overBody))
	}
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		for round := range 3 {
			reply := c.upload("", "large.png", "image/png", overFile)
			_, code, field := problem(t, reply)
			if reply.Status != http.StatusRequestEntityTooLarge || code != "FILE_TOO_LARGE" || field != "body.image" {
				t.Fatalf("round %d, file over the file limit: %d %.200s", round, reply.Status, reply.Body)
			}
			record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
			if record.Origin != "validation" || record.RestrictionID != "" {
				t.Fatalf("round %d: decision record: %+v", round, record)
			}
			reply = c.upload("", "larger.png", "image/png", overBody)
			_, code, _ = problem(t, reply)
			if reply.Status != http.StatusRequestEntityTooLarge || code != "BODY_TOO_LARGE" {
				t.Fatalf("round %d, body over the route limit: %d %.200s", round, reply.Status, reply.Body)
			}
		}
		edge := c.upload("", "huge.png", "image/png", overEdge)
		if edge.Status != http.StatusRequestEntityTooLarge {
			t.Fatalf("body over the entry limit: %d %.200s", edge.Status, edge.Body)
		}
		if seen := kit.ShopCounter(t).Routes["POST /images"]; seen != 0 {
			t.Fatalf("oversized uploads reached the origin %d times", seen)
		}
		small := c.upload("after", "photo.png", "image/png", encodePNG(t, gradient(16, 16)))
		if small.Status != http.StatusCreated {
			t.Fatalf("a valid upload after the oversized ones was refused: %d %s", small.Status, small.Body)
		}
		if reply := c.send(http.MethodGet, "/search?q=book", "", nil); reply.Status != 200 {
			t.Fatalf("the client was restricted after oversized uploads: %d %s", reply.Status, reply.Body)
		}
	})
}

func TestMalformedMultipartBodiesAreRefusedBeforeAnyFileIsProcessed(t *testing.T) {
	good := encodePNG(t, gradient(16, 16))
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		kind, body := form(t, "x", "photo.png", "image/png", good)
		cut := c.send(http.MethodPost, "/images", kind, body[:len(body)-20])
		_, code, _ := problem(t, cut)
		if cut.Status != 400 || code != "BODY_MULTIPART_INVALID" {
			t.Fatalf("body without a closing boundary: %d %s", cut.Status, cut.Body)
		}
		_, twoBody := func() (string, []byte) {
			first := bytes.Index(body, []byte("Content-Disposition: form-data; name=\"image\""))
			boundary := body[:bytes.IndexByte(body, '\r')]
			part := body[first : len(body)-len(boundary)-6]
			doubled := append([]byte{}, body[:len(body)-len(boundary)-6]...)
			doubled = append(doubled, "\r\n"...)
			doubled = append(doubled, boundary...)
			doubled = append(doubled, "\r\n"...)
			doubled = append(doubled, part...)
			doubled = append(doubled, "\r\n"...)
			doubled = append(doubled, boundary...)
			doubled = append(doubled, "--\r\n"...)
			return kind, doubled
		}()
		twice := c.send(http.MethodPost, "/images", kind, twoBody)
		_, code, _ = problem(t, twice)
		if twice.Status != 400 || code != "FILE_DUPLICATE" {
			t.Fatalf("two files under one name: %d %s", twice.Status, twice.Body)
		}
		plain := c.send(http.MethodPost, "/images", "application/json", []byte(`{"image":"x"}`))
		if plain.Status != http.StatusUnsupportedMediaType {
			t.Fatalf("json body on an upload route: %d %s", plain.Status, plain.Body)
		}
		kindOnly, _ := form(t, "", "photo.png", "image/png", good)
		_, noFile := func() (string, []byte) {
			boundary := body[:bytes.IndexByte(body, '\r')]
			out := append([]byte{}, boundary...)
			out = append(out, "\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nonly a title\r\n"...)
			out = append(out, boundary...)
			out = append(out, "--\r\n"...)
			return kindOnly, out
		}()
		missing := c.send(http.MethodPost, "/images", kind, noFile)
		_, code, _ = problem(t, missing)
		if missing.Status != 400 || code != "FILE_MISSING" {
			t.Fatalf("form without the file: %d %s", missing.Status, missing.Body)
		}
		if seen := kit.ShopCounter(t).Routes["POST /images"]; seen != 0 {
			t.Fatalf("malformed uploads reached the origin %d times", seen)
		}
	})
}
