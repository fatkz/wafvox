package stage10

import (
	"bytes"
	"net/http"
	"testing"

	"wafcore/tests/kit"
)

func route(id, method, path string) map[string]any {
	return map[string]any{"id": id, "method": method, "path": path, "mode": "enforce", "additional_query": "reject", "query": []any{}}
}

func publish(t *testing.T, lab *kit.Lab, routes ...map[string]any) {
	t.Helper()
	for _, item := range routes {
		reply := lab.Panel.Do("GET", lab.Policy("/draft"), nil)
		var draft struct {
			Revision int64 `json:"revision"`
		}
		kit.JSON(t, reply, &draft)
		if saved := lab.Panel.Do("PUT", lab.Policy("/draft/routes/"+item["id"].(string)), map[string]any{"revision": draft.Revision, "route": item}); saved.Status != 200 {
			t.Fatalf("could not save the route: %d %s", saved.Status, saved.Body)
		}
	}
	body := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/product"), body); reply.Status != 200 {
		t.Fatalf("saving the test: %d %s", reply.Status, reply.Body)
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "upload limits"})
	var version struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	kit.JSON(t, built, &version)
	if built.Status != 201 {
		t.Fatalf("version: %d %s", built.Status, built.Body)
	}
	for _, step := range []struct {
		name string
		body any
	}{{"test", nil}, {"rollout", map[string]string{"step": "full"}}} {
		if reply := lab.Panel.Do("POST", lab.Policy("/versions/"+version.ID+"/"+step.name), step.body); reply.Status != 200 {
			t.Fatalf("%s: %d %s", step.name, reply.Status, reply.Body)
		}
	}
	lab.Running(version.Label)
}

func TestProcessingTimeLimitIsAValidationAnswerAndNeverARestriction(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	lab.ResetEnforcement()
	t.Cleanup(lab.ResetEnforcement)
	search := route("search-v1", "GET", "/search")
	search["query"] = []map[string]any{{"name": "q", "type": "string", "required": true, "min_length": 1, "max_length": 100, "deny": []string{"html_tag", "control"}}}
	images := route("images-v1", "POST", "/images")
	images["body"] = map[string]any{
		"kind": "multipart", "max_bytes": 6 << 20, "required": true, "additional": "reject", "fields": []any{},
		"files": []map[string]any{{"name": "image", "required": true, "types": []string{"image/jpeg", "image/png"}, "max_bytes": 5 << 20, "max_pixels": 16000000, "max_width": 8000, "max_height": 8000}},
	}
	publish(t, lab, search, images)
	slow := encodePNG(t, deep(4000, 4000))
	if len(slow) >= 5<<20 {
		t.Fatalf("slow test image exceeds the file limit: %d", len(slow))
	}
	kind, body := form(t, "", "poster.png", "image/png", slow)
	for attempt := range 6 {
		reply := lab.Send(http.MethodPost, "/images", bytes.NewReader(body), map[string]string{"Content-Type": kind})
		_, code, field := problem(t, reply)
		if reply.Status != http.StatusUnprocessableEntity || code != "FILE_TIMEOUT" || field != "body.image" {
			t.Fatalf("attempt %d: %d %.200s", attempt, reply.Status, reply.Body)
		}
		record := lab.Record(reply.Header.Get("X-Request-Id"))
		if record.Origin != "validation" || record.Severity != "LOW" || record.RestrictionID != "" || record.UploadState != "refused" {
			t.Fatalf("attempt %d: decision record: %+v", attempt, record)
		}
	}
	kind, body = form(t, "", "icon.png", "image/png", encodePNG(t, gradient(16, 16)))
	small := lab.Send(http.MethodPost, "/images", bytes.NewReader(body), map[string]string{"Content-Type": kind})
	if small.Status != http.StatusCreated {
		t.Fatalf("a small upload after the slow ones was refused: %d %s", small.Status, small.Body)
	}
	if reply := lab.Send(http.MethodGet, "/search?q=book", nil, nil); reply.Status != 200 {
		t.Fatalf("the client was restricted after slow uploads: %d %s", reply.Status, reply.Body)
	}
}
