package stage11

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"wafcore/tests/cmd/aisim/sim"
	"wafcore/tests/kit"
)

func markers(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("testdata/markers.json")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOnlyOfferedMaskedBoundedTextReachesTheProvider(t *testing.T) {
	w := start(t)
	w.external("1.00")
	marks := markers(t)
	private := map[string]string{
		"Authorization": "Bearer " + marks["bearer"],
		"Cookie":        "sid=" + marks["cookie"],
		"X-Api-Key":     marks["client_header"],
	}
	form := url.Values{
		"name":    {marks["name"]},
		"email":   {marks["email"]},
		"message": {"Please call " + marks["number"] + " or write to " + marks["second_email"] + " about the late parcel"},
	}
	headers := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for name, value := range private {
		headers[name] = value
	}
	contact := w.lab.Send("POST", "/contact", strings.NewReader(form.Encode()), headers)
	if contact.Status/100 != 2 {
		t.Fatalf("contact form: status %d %s", contact.Status, contact.Body)
	}
	session := kit.SessionCookie(contact)
	long := strings.Repeat("windy harbour ", 120)
	body, _ := json.Marshal(map[string]any{"rating": 3, "comment": long})
	if got := w.lab.Send("POST", "/feedback", bytes.NewReader(body), map[string]string{"Content-Type": "application/json"}).Status; got/100 != 2 {
		t.Fatalf("feedback: status %d", got)
	}
	large := picture(t, 640, 11)
	if len(large) < 1<<20 {
		t.Fatalf("setup: the picture must be larger than one megabyte, it is %d bytes", len(large))
	}
	uploaded := w.upload("Harbour at dawn", "Harbour-Private.PNG", large)
	if uploaded.Status/100 != 2 {
		t.Fatalf("upload: status %d %s", uploaded.Status, uploaded.Body)
	}
	small := append(picture(t, 48, 12), []byte(marks["file"])...)
	rejected := w.upload(strings.Repeat("t", 120), "trailing.png", small)
	if rejected.Status != http.StatusBadRequest {
		t.Fatalf("an over-long caption must be refused: status %d", rejected.Status)
	}
	items := w.settled(4)
	byRoute := map[string]sampleView{}
	for _, item := range items {
		byRoute[item.RouteID+" "+item.Trigger] = item
	}
	message := byRoute["contact-v1 random"]
	if message.Field.Name != "message" || message.Redactions < 1 || strings.Contains(message.Excerpt, marks["number"]) || strings.Contains(message.Excerpt, marks["second_email"]) || !strings.Contains(message.Excerpt, "about the late parcel") {
		t.Fatalf("the message must be reviewed with its number and address masked: %+v", message)
	}
	comment := byRoute["feedback-v1 uncertain"]
	if comment.Field.Name != "comment" || comment.Field.Length != len(long) || len([]rune(comment.Excerpt)) > 512 {
		t.Fatalf("a long comment must be cut to a bounded excerpt while its real length is kept: length %d, excerpt %d runes", comment.Field.Length, len([]rune(comment.Excerpt)))
	}
	state := kit.ModelSimState(t, 50)
	if decisionCalls(state) < 4 || state.KeyLeaks != 0 {
		t.Fatalf("provider traffic: calls %v, key leaks %d", state.Calls, state.KeyLeaks)
	}
	record := w.lab.Record(contact.Header.Get("X-Request-Id"))
	forbidden := map[string]string{
		"authorization header": marks["bearer"], "cookie": marks["cookie"], "client header": marks["client_header"],
		"field that was not offered (name)": marks["name"], "field that was not offered (email)": marks["email"],
		"address inside the text": marks["second_email"], "number inside the text": marks["number"],
		"file content": marks["file"], "file name": "Harbour-Private", "organisation host": w.lab.Hostname,
		"client address": record.ClientAddress, "provider key": kit.Secret(t, "aisim/api_key"),
	}
	if session != "" {
		forbidden["session cookie"] = session
		if _, value, found := strings.Cut(session, "="); found && len(value) > 16 {
			forbidden["session identifier"] = value
		}
	}
	if record.SessionRef != "" {
		forbidden["session reference"] = record.SessionRef
	}
	largest := 0
	sawFile := false
	for _, call := range state.Requests {
		if call.Endpoint != sim.EndpointDecision {
			continue
		}
		if call.Bytes > largest {
			largest = call.Bytes
		}
		for what, value := range forbidden {
			if value != "" && strings.Contains(call.Body, value) {
				t.Fatalf("%s reached the provider in request %d", what, call.Seq)
			}
			for header, text := range call.Headers {
				if value != "" && !strings.EqualFold(header, "Authorization") && strings.Contains(text, value) {
					t.Fatalf("%s reached the provider in header %s", what, header)
				}
			}
		}
		if bytes.Contains([]byte(call.Body), large[len(large)/2:len(large)/2+48]) || bytes.Contains([]byte(call.Body), small[40:88]) {
			t.Fatalf("file bytes reached the provider in request %d", call.Seq)
		}
		if strings.Contains(call.Body, "image/png") {
			sawFile = true
			if !strings.Contains(call.Body, "png") {
				t.Fatalf("a file must be described by its extension and types: %s", call.Body)
			}
		}
	}
	if !sawFile {
		t.Fatal("no provider request described the uploaded file by its derived facts")
	}
	if largest == 0 || largest > 16<<10 {
		t.Fatalf("the largest provider request was %d bytes for an upload of %d bytes; the view must stay bounded", largest, len(large))
	}
	caption := byRoute["images-v1 random"]
	var outline struct {
		Files []struct {
			Field        string `json:"field"`
			Extension    string `json:"extension"`
			DeclaredType string `json:"declared_type"`
			DetectedType string `json:"detected_type"`
			Size         int64  `json:"size"`
		} `json:"files"`
	}
	if err := json.Unmarshal(caption.Outline, &outline); err != nil {
		t.Fatalf("outline of the upload sample: %v", err)
	}
	if caption.Excerpt != "Harbour at dawn" || len(outline.Files) != 1 || outline.Files[0].Extension != "png" || outline.Files[0].DeclaredType != "image/png" || outline.Files[0].DetectedType != "image/png" || outline.Files[0].Size != int64(len(large)) {
		t.Fatalf("an upload must be described by extension, declared type, detected type and size only: %+v %s", caption, caption.Outline)
	}
	if refusedUpload := byRoute["images-v1 uncertain"]; refusedUpload.Field.Name != "title" || refusedUpload.Field.Length != 120 {
		t.Fatalf("the refused caption must be the field under review: %+v", refusedUpload)
	}
	_, raw := w.samples()
	for what, value := range forbidden {
		if what == "organisation host" || value == "" {
			continue
		}
		if bytes.Contains(raw, []byte(value)) {
			t.Fatalf("%s was stored with the samples on the control plane", what)
		}
	}
}

func TestSensitiveAndUnofferedFieldsAreRefusedBeforeAnythingIsStored(t *testing.T) {
	w := start(t)
	marks := markers(t)
	draft := w.lab.Panel.Do("GET", w.lab.Policy("/draft"), nil)
	var current struct {
		Revision int64 `json:"revision"`
	}
	kit.JSON(t, draft, &current)
	secret := map[string]any{"id": "login-v1", "method": "POST", "path": "/login", "mode": "enforce", "additional_query": "reject", "query": []any{},
		"body": map[string]any{"kind": "form", "max_bytes": 1024, "required": true, "additional": "reject", "fields": []map[string]any{
			{"name": "password", "type": "string", "required": true, "max_length": 100, "purpose": "Account password", "review": true},
		}}}
	reply := w.lab.Panel.Do("PUT", w.lab.Policy("/draft/routes/login-v1"), map[string]any{"revision": current.Revision, "route": secret})
	if reply.Status/100 == 2 {
		t.Fatalf("a policy that offers a password field for review was accepted: %s", reply.Body)
	}
	header := map[string]any{"id": "notes-v1", "method": "GET", "path": "/notes", "mode": "enforce", "additional_query": "reject", "query": []any{},
		"headers": []map[string]any{{"name": "X-Note", "type": "string", "max_length": 100, "purpose": "Client note", "review": true}}}
	reply = w.lab.Panel.Do("PUT", w.lab.Policy("/draft/routes/notes-v1"), map[string]any{"revision": current.Revision, "route": header})
	if reply.Status/100 == 2 {
		t.Fatalf("a policy that offers a header for review was accepted: %s", reply.Body)
	}
	w.local()
	form := url.Values{"name": {marks["name"]}, "email": {marks["email"]}, "message": {"short and harmless"}}
	if got := w.lab.Send("POST", "/contact", strings.NewReader(form.Encode()), map[string]string{"Content-Type": "application/x-www-form-urlencoded"}).Status; got/100 != 2 {
		t.Fatalf("contact form: status %d", got)
	}
	items := w.settled(1)
	_, raw := w.samples()
	if len(items) != 1 || items[0].Field.Name != "message" {
		t.Fatalf("only the offered field may be sampled: %+v", items)
	}
	if bytes.Contains(raw, []byte(marks["name"])) || bytes.Contains(raw, []byte(marks["email"])) {
		t.Fatal("a field that was not offered for review was stored on the control plane")
	}
}
