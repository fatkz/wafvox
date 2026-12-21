package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func picture(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := range height {
		for x := range width {
			img.Set(x, y, color.RGBA{R: uint8(x * 7), G: uint8(y * 11), B: 90, A: 255})
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		t.Fatalf("sample image could not be encoded: %v", err)
	}
	return out.Bytes()
}

func form(t *testing.T, title string, file []byte) (string, []byte) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if title != "" {
		writer.WriteField("title", title)
	}
	if file != nil {
		part, err := writer.CreateFormFile("image", "photo.png")
		if err != nil {
			t.Fatalf("form part: %v", err)
		}
		part.Write(file)
	}
	writer.Close()
	return writer.FormDataContentType(), body.Bytes()
}

func TestImageUploadIsRecordedWithDigestAndSize(t *testing.T) {
	hits := newCounter()
	app, hook := application(hits), hooks(hits)
	file := picture(t, 12, 9)
	kind, body := form(t, "Blue lamp", file)
	rec := call(t, app, "POST", "/images", body, map[string]string{"Content-Type": kind})
	var made struct {
		ID     string `json:"id"`
		Bytes  int    `json:"bytes"`
		SHA256 string `json:"sha256"`
		Width  int    `json:"width"`
		Height int    `json:"height"`
		Format string `json:"format"`
	}
	sum := sha256.Sum256(file)
	if rec.Code != http.StatusCreated || json.Unmarshal(rec.Body.Bytes(), &made) != nil || made.Bytes != len(file) || made.SHA256 != hex.EncodeToString(sum[:]) || made.Width != 12 || made.Height != 9 || made.Format != "png" || made.ID == "" {
		t.Fatalf("upload answer: %d %s", rec.Code, rec.Body)
	}
	listed := call(t, hook, "GET", "/__test/uploads", nil, nil)
	var page struct {
		Uploads []struct {
			Field    string `json:"field"`
			Filename string `json:"filename"`
			Type     string `json:"type"`
			Bytes    int    `json:"bytes"`
			SHA256   string `json:"sha256"`
			Title    string `json:"title"`
		} `json:"uploads"`
	}
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &page) != nil || len(page.Uploads) != 1 || page.Uploads[0].SHA256 != made.SHA256 || page.Uploads[0].Title != "Blue lamp" || page.Uploads[0].Filename != "photo.png" || page.Uploads[0].Field != "image" {
		t.Fatalf("upload record: %d %s", listed.Code, listed.Body)
	}
	if kept := call(t, hook, "GET", "/__test/uploads/last", nil, nil); kept.Code != http.StatusOK || !bytes.Equal(kept.Body.Bytes(), file) {
		t.Fatalf("last upload bytes: %d, %d bytes", kept.Code, kept.Body.Len())
	}
	if rec := call(t, app, "GET", "/__test/uploads", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("upload records are exposed on the application listener: %d", rec.Code)
	}
	for name, sent := range map[string][]byte{"no file": nil, "not an image": []byte("plain text, not an image")} {
		kind, body := form(t, "x", sent)
		if rec := call(t, app, "POST", "/images", body, map[string]string{"Content-Type": kind}); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	call(t, hook, "POST", "/__test/reset", nil, nil)
	if listed := call(t, hook, "GET", "/__test/uploads", nil, nil); !strings.Contains(listed.Body.String(), `"uploads":[]`) {
		t.Fatalf("reset kept upload records: %s", listed.Body)
	}
}

func TestAccountAnswerModes(t *testing.T) {
	hits := newCounter()
	app, hook := application(hits), hooks(hits)
	plain := call(t, app, "GET", "/account", nil, nil)
	if plain.Code != http.StatusOK || plain.Header().Get("Content-Type") != "application/json; charset=utf-8" || strings.TrimSpace(plain.Body.String()) != `{"id":"u-1001","locale":"en","name":"Test User"}` {
		t.Fatalf("default account answer: %d %s", plain.Code, plain.Body)
	}
	set := func(mode, marker string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"mode": mode, "marker": marker})
		if rec := call(t, hook, "POST", "/__test/account", body, map[string]string{"Content-Type": "application/json"}); rec.Code != http.StatusNoContent {
			t.Fatalf("mode %s was not accepted: %d %s", mode, rec.Code, rec.Body)
		}
	}
	set("private", "PRIVATE-MARKER-7731")
	if rec := call(t, app, "GET", "/account", nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"internal_note":"PRIVATE-MARKER-7731"`) {
		t.Fatalf("private mode: %d %s", rec.Code, rec.Body)
	}
	set("large", "")
	if rec := call(t, app, "GET", "/account", nil, nil); rec.Code != http.StatusOK || rec.Body.Len() <= 4096 || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("large mode: %d %d bytes", rec.Code, rec.Body.Len())
	}
	set("html", "")
	if rec := call(t, app, "GET", "/account", nil, nil); rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("html mode: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	set("error", "")
	if rec := call(t, app, "GET", "/account", nil, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("error mode: %d", rec.Code)
	}
	set("stream", "STREAM-MARKER-1")
	server := httptest.NewServer(app)
	defer server.Close()
	res, err := http.Get(server.URL + "/account")
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer res.Body.Close()
	var streamed bytes.Buffer
	streamed.ReadFrom(res.Body)
	if res.ContentLength != -1 || !strings.Contains(streamed.String(), "STREAM-MARKER-1") || streamed.Len() <= 4096 {
		t.Fatalf("stream mode: length %d, %d bytes read", res.ContentLength, streamed.Len())
	}
	body, _ := json.Marshal(map[string]string{"mode": "unknown"})
	if rec := call(t, hook, "POST", "/__test/account", body, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown mode was accepted: %d", rec.Code)
	}
	call(t, hook, "POST", "/__test/reset", nil, nil)
	if rec := call(t, app, "GET", "/account", nil, nil); strings.TrimSpace(rec.Body.String()) != `{"id":"u-1001","locale":"en","name":"Test User"}` {
		t.Fatalf("reset kept the account mode: %s", rec.Body)
	}
}
