package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"strings"
	"sync"
)

const maxUploadBody = 16 << 20

type upload struct {
	Field    string `json:"field"`
	Filename string `json:"filename"`
	Type     string `json:"type"`
	Bytes    int    `json:"bytes"`
	SHA256   string `json:"sha256"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
	Format   string `json:"format"`
	Title    string `json:"title"`
}

type media struct {
	mu      sync.Mutex
	uploads []upload
	last    []byte
	mode    string
	marker  string
}

var accountModes = map[string]bool{"": true, "private": true, "large": true, "html": true, "error": true, "stream": true}

func (m *media) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.uploads, m.last, m.mode, m.marker = nil, nil, "", ""
}

func (m *media) images(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBody)
	if err := r.ParseMultipartForm(maxUploadBody); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid_form"})
		return
	}
	defer r.MultipartForm.RemoveAll()
	headers := r.MultipartForm.File["image"]
	if len(headers) != 1 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "image_required"})
		return
	}
	file, err := headers[0].Open()
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid_form"})
		return
	}
	data, err := io.ReadAll(file)
	file.Close()
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid_form"})
		return
	}
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "not_an_image"})
		return
	}
	sum := sha256.Sum256(data)
	item := upload{
		Field: "image", Filename: headers[0].Filename, Type: headers[0].Header.Get("Content-Type"), Bytes: len(data), SHA256: hex.EncodeToString(sum[:]),
		Width: config.Width, Height: config.Height, Format: format, Title: r.FormValue("title"),
	}
	m.mu.Lock()
	m.last = data
	m.uploads = append(m.uploads, item)
	if len(m.uploads) > 64 {
		m.uploads = m.uploads[len(m.uploads)-64:]
	}
	id := fmt.Sprintf("img-%d", len(m.uploads))
	m.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "bytes": item.Bytes, "sha256": item.SHA256, "width": item.Width, "height": item.Height, "format": item.Format})
}

func (m *media) account(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	mode, marker := m.mode, m.marker
	m.mu.Unlock()
	profile := map[string]any{"id": "u-1001", "name": "Test User", "locale": "en"}
	switch mode {
	case "private":
		profile["internal_note"] = marker
		writeJSON(w, http.StatusOK, profile)
	case "large":
		profile["name"] = strings.Repeat("Test User ", 600)
		writeJSON(w, http.StatusOK, profile)
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<!doctype html><title>Account</title><h1>Account</h1>")
	case "error":
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
	case "stream":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		io.WriteString(w, `{"id":"u-1001","name":"`)
		for range 8 {
			io.WriteString(w, strings.Repeat("stream ", 100))
			if flusher != nil {
				flusher.Flush()
			}
		}
		io.WriteString(w, `","locale":"en","internal_note":"`+marker+`"}`)
	default:
		writeJSON(w, http.StatusOK, profile)
	}
}

func (m *media) list(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	items := append([]upload{}, m.uploads...)
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"uploads": items})
}

func (m *media) latest(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	data := m.last
	m.mu.Unlock()
	if data == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no_upload"})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
}

func (m *media) configure(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode   string `json:"mode"`
		Marker string `json:"marker"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil || !accountModes[in.Mode] || len(in.Marker) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_mode"})
		return
	}
	m.mu.Lock()
	m.mode, m.marker = in.Mode, in.Marker
	m.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
