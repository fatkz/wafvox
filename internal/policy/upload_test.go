package policy

import (
	"strings"
	"testing"
)

func uploadRoute() Route {
	return Route{
		ID: "images-v1", Method: "POST", Path: "/images", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{},
		Body: &Body{
			Kind: "multipart", MaxBytes: 6 << 20, Required: true, Additional: "reject",
			Fields: []Param{{Name: "title", Type: "string", MaxLength: intp(80)}},
			Files:  []File{{Name: "image", Required: true, Types: []string{"image/jpeg", "image/png"}, MaxBytes: 5 << 20, MaxPixels: 16_000_000, MaxWidth: 8000, MaxHeight: 8000}},
			Upload: &Upload{AsyncOverBytes: 1 << 20, JobTTLSeconds: 300},
		},
	}
}

func TestMultipartRouteWithFileLimitsIsAccepted(t *testing.T) {
	route := uploadRoute()
	if err := route.validate(); err != nil {
		t.Fatalf("a complete upload route was rejected: %v", err)
	}
	sync := uploadRoute()
	sync.Body.Upload = nil
	if err := sync.validate(); err != nil {
		t.Fatalf("an upload route without the asynchronous option was rejected: %v", err)
	}
}

func TestMultipartRouteRejectsMissingOrUnsafeLimits(t *testing.T) {
	for name, change := range map[string]func(*Route){
		"no file definition":            func(r *Route) { r.Body.Files = nil },
		"file on a json body":           func(r *Route) { r.Body.Kind = "json"; r.Body.MaxBytes = 4096 },
		"body limit above the maximum":  func(r *Route) { r.Body.MaxBytes = MaxUploadBody + 1 },
		"file larger than the body":     func(r *Route) { r.Body.Files[0].MaxBytes = r.Body.MaxBytes + 1 },
		"file without a byte limit":     func(r *Route) { r.Body.Files[0].MaxBytes = 0 },
		"file without a pixel limit":    func(r *Route) { r.Body.Files[0].MaxPixels = 0 },
		"pixel limit above the maximum": func(r *Route) { r.Body.Files[0].MaxPixels = MaxUploadPixels + 1 },
		"no width limit":                func(r *Route) { r.Body.Files[0].MaxWidth = 0 },
		"no height limit":               func(r *Route) { r.Body.Files[0].MaxHeight = 0 },
		"no accepted type":              func(r *Route) { r.Body.Files[0].Types = nil },
		"unsupported type":              func(r *Route) { r.Body.Files[0].Types = []string{"image/svg+xml"} },
		"duplicate type":                func(r *Route) { r.Body.Files[0].Types = []string{"image/png", "image/png"} },
		"file name with a path":         func(r *Route) { r.Body.Files[0].Name = "../image" },
		"file and field share a name":   func(r *Route) { r.Body.Files[0].Name = "title" },
		"two files with one name":       func(r *Route) { r.Body.Files = append(r.Body.Files, r.Body.Files[0]) },
		"too many files":                func(r *Route) { r.Body.Files = make([]File, 9) },
		"additional parts allowed":      func(r *Route) { r.Body.Additional = "allow" },
		"multi-valued text field":       func(r *Route) { r.Body.Fields[0].Multi = true },
		"negative asynchronous size":    func(r *Route) { r.Body.Upload.AsyncOverBytes = -1 },
		"job lifetime too short":        func(r *Route) { r.Body.Upload.JobTTLSeconds = 5 },
		"job lifetime too long":         func(r *Route) { r.Body.Upload.JobTTLSeconds = 7200 },
		"upload options without files":  func(r *Route) { r.Body.Kind = "form"; r.Body.MaxBytes = 4096; r.Body.Files = nil },
		"get with an upload":            func(r *Route) { r.Method = "GET" },
	} {
		t.Run(name, func(t *testing.T) {
			route := uploadRoute()
			change(&route)
			if err := route.validate(); err == nil {
				t.Fatal("the route was accepted")
			}
		})
	}
}

func TestResponsePolicyLimitsAreValidated(t *testing.T) {
	base := func() Route {
		return Route{ID: "search-v1", Method: "GET", Path: "/search", Mode: "enforce", AdditionalQuery: "reject", Query: []Param{}, Response: &Response{Fields: []string{"items[].id"}}}
	}
	plain := base()
	if err := plain.validate(); err != nil {
		t.Fatalf("a field list alone must stay valid: %v", err)
	}
	full := base()
	full.Response = &Response{Fields: []string{"items[].id"}, Statuses: []int{200, 404}, MediaTypes: []string{"application/json"}, MaxBytes: 32 << 10, Unchecked: "hold"}
	if err := full.validate(); err != nil {
		t.Fatalf("a complete response policy was rejected: %v", err)
	}
	for name, change := range map[string]func(*Response){
		"status below the range":     func(r *Response) { r.Statuses = []int{99} },
		"status above the range":     func(r *Response) { r.Statuses = []int{600} },
		"duplicate status":           func(r *Response) { r.Statuses = []int{200, 200} },
		"too many statuses":          func(r *Response) { r.Statuses = make([]int, 33) },
		"media type with parameters": func(r *Response) { r.MediaTypes = []string{"application/json; charset=utf-8"} },
		"media type that is no json": func(r *Response) { r.MediaTypes = []string{"text/html"} },
		"duplicate media type":       func(r *Response) { r.MediaTypes = []string{"application/json", "application/json"} },
		"negative size":              func(r *Response) { r.MaxBytes = -1 },
		"size above the maximum":     func(r *Response) { r.MaxBytes = MaxInspectedResponse + 1 },
		"unknown unchecked policy":   func(r *Response) { r.Unchecked = "drop" },
	} {
		t.Run(name, func(t *testing.T) {
			route := base()
			change(route.Response)
			err := route.validate()
			if err == nil || !strings.Contains(err.Error(), "search-v1") {
				t.Fatalf("an invalid response policy was accepted: %v", err)
			}
		})
	}
}

func TestResponseDefaults(t *testing.T) {
	plain := Response{Fields: []string{"a"}}
	if plain.Limit() != DefaultInspectedResponse || plain.Hold() || !plain.Media("application/json") || !plain.Media("application/problem+json") || plain.Media("text/html") || !plain.Status(200) || !plain.Status(404) {
		t.Fatalf("defaults of a plain field list changed: limit %d hold %v", plain.Limit(), plain.Hold())
	}
	strict := Response{Fields: []string{"a"}, Statuses: []int{200}, MediaTypes: []string{"application/json"}, MaxBytes: 1024, Unchecked: "hold"}
	if strict.Limit() != 1024 || !strict.Hold() || strict.Status(404) || !strict.Status(200) || strict.Media("application/problem+json") {
		t.Fatalf("explicit response settings are not applied")
	}
}
