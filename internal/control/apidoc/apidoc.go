package apidoc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"go.yaml.in/yaml/v3"

	"wafcore/api"
)

const (
	JSONPath     = "/api/v1/openapi.json"
	YAMLPath     = "/api/v1/openapi.yaml"
	cacheControl = "public, max-age=300"
)

type Document struct {
	Tree map[string]any
	yaml []byte
	json []byte
	etag string
}

func Load(source []byte) (*Document, error) {
	var tree map[string]any
	if err := yaml.Unmarshal(source, &tree); err != nil {
		return nil, fmt.Errorf("management API document is not valid YAML: %w", err)
	}
	if version, _ := tree["openapi"].(string); !strings.HasPrefix(version, "3.1.") {
		return nil, errors.New("management API document is not OpenAPI 3.1")
	}
	encoded, err := json.Marshal(tree)
	if err != nil {
		return nil, fmt.Errorf("management API document cannot be encoded as JSON: %w", err)
	}
	sum := sha256.Sum256(source)
	return &Document{Tree: tree, yaml: source, json: encoded, etag: `"` + hex.EncodeToString(sum[:12]) + `"`}, nil
}

func Embedded() (*Document, error) {
	return Load(api.Management)
}

func (d *Document) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+JSONPath, d.serveJSON)
	mux.HandleFunc("GET "+YAMLPath, d.serveYAML)
}

func (d *Document) serveJSON(w http.ResponseWriter, r *http.Request) {
	d.serve(w, r, "application/json; charset=utf-8", d.json)
}

func (d *Document) serveYAML(w http.ResponseWriter, r *http.Request) {
	d.serve(w, r, "application/yaml; charset=utf-8", d.yaml)
}

func (d *Document) serve(w http.ResponseWriter, r *http.Request, media string, body []byte) {
	header := w.Header()
	header.Set("Cache-Control", cacheControl)
	header.Set("ETag", d.etag)
	header.Set("X-Content-Type-Options", "nosniff")
	if matches(r.Header.Get("If-None-Match"), d.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	header.Set("Content-Type", media)
	header.Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func matches(header, etag string) bool {
	for _, item := range strings.Split(header, ",") {
		item = strings.TrimPrefix(strings.TrimSpace(item), "W/")
		if item == etag || item == "*" {
			return true
		}
	}
	return false
}
