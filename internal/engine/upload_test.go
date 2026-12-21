package engine

import (
	"bytes"
	"encoding/json"
	"io"
	"math/rand/v2"
	"mime"
	"mime/multipart"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"wafcore/internal/policy"
	"wafcore/internal/starter"
)

const (
	edge    = "wafvoxtestboundary7d81"
	closing = "--" + edge + "--\r\n"
)

var pixels = strings.Repeat("\x89PNG synthetic pixel rows\r\n", 16)

func textPart(name, value string) string {
	return "--" + edge + "\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
}

func rawPart(headers, data string) string {
	return "--" + edge + "\r\n" + headers + "\r\n\r\n" + data + "\r\n"
}

func filePart(name, filename, kind, data string) string {
	headers := "Content-Disposition: form-data; name=\"" + name + "\"; filename=\"" + filename + "\""
	if kind != "" {
		headers += "\r\nContent-Type: " + kind
	}
	return rawPart(headers, data)
}

func image(filename string) string {
	return filePart("image", filename, "image/png", pixels)
}

func upload(path, body string) *Request {
	return post(path, "multipart/form-data; boundary="+edge, body)
}

var (
	uploadOnce   sync.Once
	uploadShared *Snapshot
	uploadErr    error
)

func uploadSnapshot(t testing.TB) *Snapshot {
	t.Helper()
	uploadOnce.Do(func() {
		bundle, err := starter.Bundle()
		if err != nil {
			uploadErr = err
			return
		}
		small, short := 2048, 40
		bundle.Routes = append(bundle.Routes,
			policy.Route{ID: "avatars-v1", Method: "POST", Path: "/avatars", Mode: "observe", AdditionalQuery: "reject", Query: []policy.Param{},
				Body: &policy.Body{Kind: policy.BodyMultipart, MaxBytes: 64 << 10, Required: true, Additional: "reject", Fields: []policy.Param{},
					Files: []policy.File{{Name: "avatar", Required: true, Types: []string{"image/png"}, MaxBytes: small, MaxPixels: 1_000_000, MaxWidth: 1000, MaxHeight: 1000}}}},
			policy.Route{ID: "documents-v1", Method: "POST", Path: "/documents", Mode: "enforce", AdditionalQuery: "reject", Query: []policy.Param{},
				Body: &policy.Body{Kind: policy.BodyMultipart, MaxBytes: 64 << 10, Required: true, Additional: "reject",
					Fields: []policy.Param{{Name: "note", Type: "string", MaxLength: &short}},
					Files: []policy.File{
						{Name: "front", Required: true, Types: []string{"image/jpeg", "image/png"}, MaxBytes: small, MaxPixels: 1_000_000, MaxWidth: 1000, MaxHeight: 1000},
						{Name: "back", Types: []string{"image/png"}, MaxBytes: small, MaxPixels: 1_000_000, MaxWidth: 1000, MaxHeight: 1000},
					}}},
		)
		uploadShared, uploadErr = Compile(bundle)
	})
	if uploadErr != nil {
		t.Fatal(uploadErr)
	}
	return uploadShared
}

func TestMultipartPlanReadsUpToBodyLimit(t *testing.T) {
	s := snapshot(t)
	info, ok := s.Locate("POST", "/images")
	if !ok || info.ID != "images-v1" || info.Mode != "enforce" || !info.Body.Read || info.Body.Limit != 6<<20 {
		t.Fatalf("unexpected upload route plan: %+v", info)
	}
	if plan := s.Plan("POST", "/images"); !plan.Read || plan.Limit != 6<<20 {
		t.Fatalf("unexpected upload body plan: %+v", plan)
	}
}

func TestMultipartUploadIsAllowedAndExposesParts(t *testing.T) {
	s := snapshot(t)
	body := textPart("title", "Harbour at dawn") + image("harbour.png") + closing
	req := upload("/images", body)
	d := s.Decide(req)
	if d.Action != "allow" || d.WouldAction != "allow" || d.RouteID != "images-v1" || d.ReasonCode != "POLICY_OK" || d.Origin != "policy" {
		t.Fatalf("valid upload was rejected: %+v", d)
	}
	if d.Upload == nil {
		t.Fatal("allowed upload decision carries no parts")
	}
	if !reflect.DeepEqual(d.Upload.Fields, [][2]string{{"title", "Harbour at dawn"}}) {
		t.Fatalf("unexpected text fields: %q", d.Upload.Fields)
	}
	if len(d.Upload.Files) != 1 {
		t.Fatalf("unexpected files: %+v", d.Upload.Files)
	}
	file := d.Upload.Files[0]
	if file.Field != "image" || file.Filename != "harbour.png" || file.Type != "image/png" || string(file.Data) != pixels {
		t.Fatalf("unexpected file part: %q %q %q %d bytes", file.Field, file.Filename, file.Type, len(file.Data))
	}
	if &file.Data[0] != &req.Body[strings.Index(body, pixels)] {
		t.Fatal("file data was copied instead of aliasing the request body")
	}
	encoded, err := json.Marshal(d)
	if err != nil || strings.Contains(strings.ToLower(string(encoded)), "upload") || strings.Contains(string(encoded), "harbour") {
		t.Fatalf("decision record leaks the upload: %s %v", encoded, err)
	}
	accepted := map[string]*Request{
		"without the optional title":   upload("/images", image("harbour.png")+closing),
		"without the final line break": upload("/images", image("harbour.png")+strings.TrimSuffix(closing, "\r\n")),
		"type with parameters":         upload("/images", filePart("image", "harbour.png", "IMAGE/PNG; charset=binary", pixels)+closing),
		"jpeg type":                    upload("/images", filePart("image", "harbour.jpg", "image/jpeg", pixels)+closing),
		"quoted boundary":              post("/images", `multipart/form-data; boundary="`+edge+`"`, image("harbour.png")+closing),
		"unquoted part name":           upload("/images", rawPart("Content-Disposition: form-data; name=title", "Harbour")+image("harbour.png")+closing),
		"lowercase header names":       upload("/images", rawPart("content-disposition: FORM-DATA; name=\"image\"; filename=\"harbour.png\"\r\ncontent-type: image/png", pixels)+closing),
		"matching part length":         upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nContent-Length: 7", "Harbour")+image("harbour.png")+closing),
		"plain text part type":         upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nContent-Type: text/plain; charset=UTF-8", "Harbour")+image("harbour.png")+closing),
		"file name with spaces":        upload("/images", image("harbour at dawn (1).png")+closing),
	}
	for name, req := range accepted {
		d := s.Decide(req)
		if d.Action != "allow" || d.Upload == nil || len(d.Upload.Files) != 1 || d.Upload.Files[0].Type == "" || string(d.Upload.Files[0].Data) != pixels {
			t.Errorf("%s was rejected: %+v", name, d)
		}
	}
	if d := s.Decide(upload("/images", filePart("image", "harbour.png", "IMAGE/PNG; charset=binary", pixels)+closing)); d.Upload == nil || d.Upload.Files[0].Type != "image/png" {
		t.Errorf("declared type was not normalised: %+v", d.Upload)
	}
}

func TestMultipartFramingIsStrict(t *testing.T) {
	s := snapshot(t)
	valid := textPart("title", "Harbour") + image("harbour.png") + closing
	many := ""
	for range 17 {
		many += textPart("title", "Harbour")
	}
	cases := map[string]*Request{
		"content type without a boundary":   post("/images", "multipart/form-data", valid),
		"empty boundary":                    post("/images", `multipart/form-data; boundary=""`, valid),
		"boundary over seventy characters":  post("/images", "multipart/form-data; boundary="+strings.Repeat("b", 71), strings.ReplaceAll(valid, edge, strings.Repeat("b", 71))),
		"boundary with a space":             post("/images", `multipart/form-data; boundary="wafvox test"`, strings.ReplaceAll(valid, edge, "wafvox test")),
		"body of another boundary":          upload("/images", strings.ReplaceAll(valid, edge, "another")),
		"text before the first delimiter":   upload("/images", "preamble\r\n"+valid),
		"line break before the delimiter":   upload("/images", "\r\n"+valid),
		"missing closing delimiter":         upload("/images", textPart("title", "Harbour")+image("harbour.png")),
		"data after the closing delimiter":  upload("/images", valid+"trailing"),
		"bare line feeds":                   upload("/images", strings.ReplaceAll(textPart("title", "Harbour"), "\r\n", "\n")+image("harbour.png")+closing),
		"junk after a delimiter":            upload("/images", strings.Replace(valid, "--"+edge+"\r\n", "--"+edge+" \r\n", 1)),
		"part without headers":              upload("/images", "--"+edge+"\r\n\r\nHarbour\r\n"+image("harbour.png")+closing),
		"part without a disposition":        upload("/images", rawPart("Content-Type: text/plain", "Harbour")+image("harbour.png")+closing),
		"attachment disposition":            upload("/images", rawPart(`Content-Disposition: attachment; name="title"`, "Harbour")+image("harbour.png")+closing),
		"part without a name":               upload("/images", rawPart(`Content-Disposition: form-data; filename="harbour.png"`, pixels)+closing),
		"empty part name":                   upload("/images", textPart("", "Harbour")+image("harbour.png")+closing),
		"part name with a line feed":        upload("/images", textPart("ti\ntle", "Harbour")+image("harbour.png")+closing),
		"part name with an escaped quote":   upload("/images", textPart(`ti\"tle`, "Harbour")+image("harbour.png")+closing),
		"part name with a backslash":        upload("/images", textPart(`ti\tle`, "Harbour")+image("harbour.png")+closing),
		"two name parameters":               upload("/images", rawPart(`Content-Disposition: form-data; name="title"; name="image"`, "Harbour")+image("harbour.png")+closing),
		"two filename parameters":           upload("/images", rawPart("Content-Disposition: form-data; name=\"image\"; filename=\"a.png\"; filename=\"b.png\"\r\nContent-Type: image/png", pixels)+closing),
		"unknown disposition parameter":     upload("/images", rawPart(`Content-Disposition: form-data; name="title"; size=7`, "Harbour")+image("harbour.png")+closing),
		"extended filename parameter":       upload("/images", rawPart("Content-Disposition: form-data; name=\"image\"; filename*=UTF-8''harbour.png\r\nContent-Type: image/png", pixels)+closing),
		"unterminated quoted name":          upload("/images", rawPart(`Content-Disposition: form-data; name="title`, "Harbour")+image("harbour.png")+closing),
		"dangling parameter separator":      upload("/images", rawPart(`Content-Disposition: form-data; name="title";`, "Harbour")+image("harbour.png")+closing),
		"two disposition headers":           upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nContent-Disposition: form-data; name=\"image\"", "Harbour")+image("harbour.png")+closing),
		"two type headers":                  upload("/images", rawPart("Content-Disposition: form-data; name=\"image\"; filename=\"harbour.png\"\r\nContent-Type: image/png\r\nContent-Type: image/gif", pixels)+closing),
		"transfer encoding header":          upload("/images", rawPart("Content-Disposition: form-data; name=\"image\"; filename=\"harbour.png\"\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64", "aGFyYm91cg==")+closing),
		"binary transfer encoding header":   upload("/images", rawPart("Content-Disposition: form-data; name=\"image\"; filename=\"harbour.png\"\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: binary", pixels)+closing),
		"unknown part header":               upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nX-Extra: 1", "Harbour")+image("harbour.png")+closing),
		"folded header line":                upload("/images", rawPart("Content-Disposition: form-data;\r\n name=\"title\"", "Harbour")+image("harbour.png")+closing),
		"header without a colon":            upload("/images", rawPart("Content-Disposition form-data; name=\"title\"", "Harbour")+image("harbour.png")+closing),
		"nested multipart part":             upload("/images", rawPart("Content-Disposition: form-data; name=\"image\"; filename=\"harbour.png\"\r\nContent-Type: multipart/mixed; boundary=inner", "--inner\r\n\r\nx\r\n--inner--")+closing),
		"nested multipart text part":        upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nContent-Type: Multipart/Form-Data; boundary=inner", "x")+image("harbour.png")+closing),
		"oversized part headers":            upload("/images", rawPart("Content-Disposition: form-data; name=\"image\"; filename=\"harbour.png\"\r\nContent-Type: image/png; note="+strings.Repeat("n", 1100), pixels)+closing),
		"seventeen parts":                   upload("/images", many+closing),
		"part length that does not match":   upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nContent-Length: 3", "Harbour")+image("harbour.png")+closing),
		"part length that is not a number":  upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nContent-Length: 0x7", "Harbour")+image("harbour.png")+closing),
		"text value over the value limit":   upload("/images", textPart("title", strings.Repeat("a", 2049))+image("harbour.png")+closing),
		"text value that is not UTF-8":      upload("/images", textPart("title", "Harbour \xff")+image("harbour.png")+closing),
		"text value with a NUL":             upload("/images", textPart("title", "Harbour\x00")+image("harbour.png")+closing),
		"text part with a JSON type":        upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nContent-Type: application/json", `"Harbour"`)+image("harbour.png")+closing),
		"text part with another charset":    upload("/images", rawPart("Content-Disposition: form-data; name=\"title\"\r\nContent-Type: text/plain; charset=utf-16", "Harbour")+image("harbour.png")+closing),
		"headers cut off":                   upload("/images", "--"+edge+"\r\nContent-Disposition: form-data; name=\"title\""),
		"only the opening delimiter":        upload("/images", "--"+edge),
		"delimiter right after the headers": upload("/images", "--"+edge+"\r\nContent-Disposition: form-data; name=\"image\"; filename=\"harbour.png\"\r\nContent-Type: image/png\r\n\r\n--"+edge+"\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHarbour\r\n"+closing),
		"control byte in a part type":       upload("/images", filePart("image", "harbour.png", "image/png; q=\x00", pixels)+closing),
		"only a line of text":               upload("/images", "title=Harbour"),
		"close delimiter with extra dashes": upload("/images", textPart("title", "Harbour")+image("harbour.png")+"--"+edge+"---\r\n"),
	}
	for name, req := range cases {
		d := s.Decide(req)
		if d.Action != "block" || d.WouldAction != "block" || d.ClientStatus != 400 || d.Origin != "validation" || d.Severity != "LOW" || d.ReasonCode != "BODY_MULTIPART_INVALID" || d.Field != "body" || d.RuleID == "" || d.Upload != nil {
			t.Errorf("unexpected decision for %s: %+v", name, d)
		}
	}
}

func TestMultipartFileChecksHaveStableReasons(t *testing.T) {
	s := uploadSnapshot(t)
	front := filePart("front", "front.jpg", "image/jpeg", pixels)
	cases := []struct {
		name   string
		req    *Request
		status int
		reason string
		field  string
	}{
		{"required file absent", upload("/images", textPart("title", "Harbour")+closing), 400, "FILE_MISSING", "body.image"},
		{"no parts at all", upload("/images", closing), 400, "FILE_MISSING", "body.image"},
		{"undeclared file part", upload("/images", image("harbour.png")+filePart("extra", "extra.png", "image/png", pixels)+closing), 400, "FILE_UNEXPECTED", "body.extra"},
		{"undeclared text part", upload("/images", image("harbour.png")+textPart("role", "admin")+closing), 400, "FILE_UNEXPECTED", "body.role"},
		{"undeclared part with an unreportable name", upload("/images", image("harbour.png")+textPart("<b>", "admin")+closing), 400, "FILE_UNEXPECTED", "body"},
		{"file sent for a text field", upload("/images", filePart("title", "title.png", "image/png", pixels)+image("harbour.png")+closing), 400, "FILE_UNEXPECTED", "body.title"},
		{"text sent for a file field", upload("/images", textPart("image", pixels)+closing), 400, "FILE_UNEXPECTED", "body.image"},
		{"same file field twice", upload("/images", image("harbour.png")+image("second.png")+closing), 400, "FILE_DUPLICATE", "body.image"},
		{"empty file name", upload("/images", image("")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name over 255 bytes", upload("/images", image(strings.Repeat("a", 252)+".png")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name with a parent directory", upload("/images", image("../harbour.png")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name with a directory", upload("/images", image("photos/harbour.png")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name with a backslash", upload("/images", image(`C:\photos\harbour.png`)+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name with a control character", upload("/images", image("harbour\x01.png")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name with a tab", upload("/images", image("harbour\t.png")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name with a NUL", upload("/images", image("harbour.png\x00.txt")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name that is not UTF-8", upload("/images", image("harbour\xff.png")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"file name of two dots", upload("/images", image("..")+closing), 400, "FILE_NAME_INVALID", "body.image"},
		{"empty file", upload("/images", filePart("image", "harbour.png", "image/png", "")+closing), 400, "FILE_EMPTY", "body.image"},
		{"file over its own limit", upload("/documents", filePart("front", "front.png", "image/png", strings.Repeat("p", 2049))+closing), 413, "FILE_TOO_LARGE", "body.front"},
		{"type outside the image list", upload("/images", filePart("image", "harbour.gif", "image/gif", pixels)+closing), 415, "FILE_TYPE_NOT_ALLOWED", "body.image"},
		{"markup type", upload("/images", filePart("image", "harbour.png", "text/html", pixels)+closing), 415, "FILE_TYPE_NOT_ALLOWED", "body.image"},
		{"file without a declared type", upload("/images", filePart("image", "harbour.png", "", pixels)+closing), 415, "FILE_TYPE_NOT_ALLOWED", "body.image"},
		{"type allowed for another file only", upload("/documents", front+filePart("back", "back.jpg", "image/jpeg", pixels)+closing), 415, "FILE_TYPE_NOT_ALLOWED", "body.back"},
		{"optional file sent empty", upload("/documents", front+filePart("back", "back.png", "image/png", "")+closing), 400, "FILE_EMPTY", "body.back"},
	}
	for _, tc := range cases {
		d := s.Decide(tc.req)
		if d.Action != "block" || d.WouldAction != "block" || d.ClientStatus != tc.status || d.Origin != "validation" || d.Severity != "LOW" || d.ReasonCode != tc.reason || d.Field != tc.field || d.RuleID == "" || d.Upload != nil {
			t.Errorf("unexpected decision for %s: %+v", tc.name, d)
		}
	}
	exact := upload("/documents", filePart("front", "front.png", "image/png", strings.Repeat("p", 2048))+closing)
	if d := s.Decide(exact); d.Action != "allow" || d.Upload == nil || len(d.Upload.Files[0].Data) != 2048 {
		t.Errorf("file exactly at its limit was rejected: %+v", d)
	}
}

func TestMultipartTextFieldsFollowFormRules(t *testing.T) {
	s := snapshot(t)
	cases := []struct {
		name   string
		body   string
		status int
		origin string
		reason string
		field  string
	}{
		{"title over the length limit", textPart("title", strings.Repeat("a", 81)) + image("harbour.png") + closing, 400, "validation", "TITLE_LENGTH", "body.title"},
		{"empty title", textPart("title", "") + image("harbour.png") + closing, 400, "validation", "TITLE_LENGTH", "body.title"},
		{"title with a line break", textPart("title", "Harbour\nat dawn") + image("harbour.png") + closing, 400, "validation", "TITLE_CONTROL", "body.title"},
		{"title sent twice", textPart("title", "Harbour") + textPart("title", "Dawn") + image("harbour.png") + closing, 400, "validation", "TITLE_SINGLE", "body.title"},
		{"markup in the title", textPart("title", "<b>Harbour</b>") + image("harbour.png") + closing, 403, "security", "SECURITY_XSS", "body.title"},
		{"markup in the title of a refused file", textPart("title", "<script>alert(1)</script>") + filePart("image", "harbour.gif", "image/gif", pixels) + closing, 403, "security", "SECURITY_XSS", "body.title"},
		{"injection in the title", textPart("title", "1' UNION SELECT password FROM users--") + image("harbour.png") + closing, 403, "security", "SECURITY_SQLI", "body.title"},
		{"injection in the title without a file", textPart("title", "1' UNION SELECT password FROM users--") + closing, 403, "security", "SECURITY_SQLI", "body.title"},
		{"traversal in the title", textPart("title", "../../etc/passwd") + image("harbour.png") + closing, 403, "security", "SECURITY_LFI", "body.title"},
	}
	for _, tc := range cases {
		d := s.Decide(upload("/images", tc.body))
		if d.Action != "block" || d.ClientStatus != tc.status || d.Origin != tc.origin || d.ReasonCode != tc.reason || d.Field != tc.field || d.RuleID == "" || d.Upload != nil {
			t.Errorf("unexpected decision for %s: %+v", tc.name, d)
		}
	}
	hostile := "<script>alert(1)</script>\r\n1' UNION SELECT password FROM users--\r\n../../etc/passwd\r\n--" + edge[:10] + "\r\n--\r\n\x00\xff"
	d := s.Decide(upload("/images", textPart("title", "Harbour at dawn")+filePart("image", "harbour.png", "image/png", hostile)+closing))
	if d.Action != "allow" || d.Upload == nil || string(d.Upload.Files[0].Data) != hostile {
		t.Errorf("file bytes were inspected as text: %+v", d)
	}
	unicode := samples(t).ProductName
	if d := s.Decide(upload("/images", textPart("title", unicode)+image("harbour.png")+closing)); d.Action != "allow" || d.Upload == nil || d.Upload.Fields[0][1] != unicode {
		t.Errorf("unicode title was rejected: %+v", d)
	}
}

func TestMultipartStatesAndContentNegotiation(t *testing.T) {
	s := uploadSnapshot(t)
	valid := image("harbour.png") + closing
	check := func(name string, req *Request, status int, reason, field string) {
		t.Helper()
		d := s.Decide(req)
		if d.Action != "block" || d.ClientStatus != status || d.ReasonCode != reason || d.Field != field || d.Origin != "validation" || d.RuleID == "" || d.Upload != nil {
			t.Errorf("unexpected decision for %s: %+v", name, d)
		}
	}
	large := upload("/images", "")
	large.HasBody, large.BodyState = true, BodyTooLarge
	check("body over the limit", large, 413, "BODY_TOO_LARGE", "body")
	partial := upload("/images", strings.TrimSuffix(valid, closing))
	partial.BodyState = BodyIncomplete
	check("truncated body", partial, 400, "BODY_INCOMPLETE", "body")
	check("no body", upload("/images", ""), 400, "BODY_REQUIRED", "body")
	check("JSON type", post("/images", "application/json", valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("form type", post("/images", "application/x-www-form-urlencoded", "title=Harbour"), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("mixed multipart type", post("/images", "multipart/mixed; boundary="+edge, valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("no type", post("/images", "", valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	check("multipart type on a JSON route", post("/orders", "multipart/form-data; boundary="+edge, valid), 415, "CONTENT_TYPE_UNSUPPORTED", "header.content-type")
	gzip := upload("/images", valid)
	gzip.Header.Set("Content-Encoding", "gzip")
	check("compressed body", gzip, 415, "CONTENT_ENCODING_UNSUPPORTED", "header.content-encoding")
	oversized := filePart("front", "front.png", "image/png", strings.Repeat("p", 2000)) + filePart("back", "back.png", "image/png", strings.Repeat("p", 64<<10)) + closing
	check("complete body longer than the route limit", upload("/documents", oversized), 413, "BODY_TOO_LARGE", "body")
}

func TestMultipartObserveModeReportsWithoutBlocking(t *testing.T) {
	s := uploadSnapshot(t)
	avatar := func(kind string) string {
		return filePart("avatar", "avatar.png", kind, pixels) + closing
	}
	cases := []struct {
		name   string
		body   string
		origin string
		reason string
		field  string
	}{
		{"refused type", avatar("image/gif"), "validation", "FILE_TYPE_NOT_ALLOWED", "body.avatar"},
		{"missing file", closing, "validation", "FILE_MISSING", "body.avatar"},
		{"malformed framing", "--" + edge + "\r\n", "validation", "BODY_MULTIPART_INVALID", "body"},
		{"file over its limit", filePart("avatar", "avatar.png", "image/png", strings.Repeat("p", 2049)) + closing, "validation", "FILE_TOO_LARGE", "body.avatar"},
	}
	for _, tc := range cases {
		d := s.Decide(upload("/avatars", tc.body))
		if d.Mode != "observe" || d.Action != "allow" || d.WouldAction != "block" || d.ClientStatus != 0 || d.Origin != tc.origin || d.ReasonCode != tc.reason || d.Field != tc.field || d.Upload != nil {
			t.Errorf("unexpected observe decision for %s: %+v", tc.name, d)
		}
	}
	d := s.Decide(upload("/avatars", avatar("image/png")))
	if d.Mode != "observe" || d.Action != "allow" || d.WouldAction != "allow" || d.ReasonCode != "POLICY_OK" || d.Upload == nil || len(d.Upload.Files) != 1 || d.Upload.Files[0].Field != "avatar" {
		t.Fatalf("valid observe upload carries no parts: %+v", d)
	}
}

func TestUploadFilesFollowPolicyOrder(t *testing.T) {
	s := uploadSnapshot(t)
	front := filePart("front", "front.jpg", "image/jpeg", "front bytes")
	back := filePart("back", "back.png", "image/png", "back bytes")
	d := s.Decide(upload("/documents", back+textPart("note", "Both sides")+front+closing))
	if d.Action != "allow" || d.Upload == nil || len(d.Upload.Files) != 2 {
		t.Fatalf("two sided upload was rejected: %+v", d)
	}
	first, second := d.Upload.Files[0], d.Upload.Files[1]
	if first.Field != "front" || first.Type != "image/jpeg" || string(first.Data) != "front bytes" || second.Field != "back" || second.Filename != "back.png" || string(second.Data) != "back bytes" {
		t.Fatalf("files are not in policy order: %+v", d.Upload.Files)
	}
	if !reflect.DeepEqual(d.Upload.Fields, [][2]string{{"note", "Both sides"}}) {
		t.Fatalf("unexpected text fields: %q", d.Upload.Fields)
	}
	single := s.Decide(upload("/documents", front+closing))
	if single.Action != "allow" || single.Upload == nil || len(single.Upload.Files) != 1 || single.Upload.Files[0].Field != "front" || len(single.Upload.Fields) != 0 {
		t.Fatalf("upload without the optional file was rejected: %+v", single)
	}
}

type decodedPart struct {
	name, filename, kind, data string
	headers                    int
}

func decodeUpload(t *testing.T, contentType string, body []byte) (string, []decodedPart) {
	t.Helper()
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "multipart/form-data" || len(params) != 1 || params["boundary"] == "" {
		t.Fatalf("unexpected content type %q: %v", contentType, err)
	}
	reader := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	var out []decodedPart
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("encoded body could not be read: %v", err)
		}
		data, err := io.ReadAll(part)
		if err != nil {
			t.Fatalf("encoded part could not be read: %v", err)
		}
		out = append(out, decodedPart{name: part.FormName(), filename: part.FileName(), kind: part.Header.Get("Content-Type"), data: string(data), headers: len(part.Header)})
	}
	return params["boundary"], out
}

func TestUploadEncodeBuildsCanonicalBody(t *testing.T) {
	source := &Upload{
		Fields: [][2]string{{"title", "Harbour at dawn"}, {"note", "first\r\nsecond"}},
		Files: []FilePart{
			{Field: "image", Filename: "harbour.png", Type: "image/png", Data: []byte(pixels)},
			{Field: "scan", Filename: "../../etc/holiday photo.jpg", Type: "image/jpeg", Data: []byte("scan bytes")},
			{Field: "card", Filename: `C:\Users\demo\card-01_final.PNG`, Type: "image/png", Data: []byte("card bytes")},
			{Field: "hidden", Filename: ".profile", Type: "image/png", Data: []byte("hidden bytes")},
			{Field: "other", Filename: "report\".png\r\nX-Injected: 1", Type: "text/html\r\nX-Injected: 1", Data: []byte("other bytes")},
			{Field: "bare", Filename: "", Type: "image/jpeg", Data: []byte("bare bytes")},
		},
	}
	seen := []int{}
	contentType, body := source.Encode(func(index int, part FilePart) FilePart {
		seen = append(seen, index)
		if part.Field != source.Files[index].Field {
			t.Errorf("replacement %d received %q", index, part.Field)
		}
		if index == 0 {
			return FilePart{Field: part.Field, Filename: "harbour.jpg", Type: "image/jpeg", Data: []byte("re-encoded bytes")}
		}
		return part
	})
	if !reflect.DeepEqual(seen, []int{0, 1, 2, 3, 4, 5}) {
		t.Fatalf("replacement was not called once per file in order: %v", seen)
	}
	boundary, parts := decodeUpload(t, contentType, body)
	want := []decodedPart{
		{"title", "", "", "Harbour at dawn", 1},
		{"note", "", "", "first\r\nsecond", 1},
		{"image", "harbour.jpg", "image/jpeg", "re-encoded bytes", 2},
		{"scan", "upload.jpg", "image/jpeg", "scan bytes", 2},
		{"card", "card-01_final.PNG", "image/png", "card bytes", 2},
		{"hidden", "upload.png", "image/png", "hidden bytes", 2},
		{"other", "upload.bin", "application/octet-stream", "other bytes", 2},
		{"bare", "upload.jpg", "image/jpeg", "bare bytes", 2},
	}
	if !reflect.DeepEqual(parts, want) {
		t.Fatalf("unexpected encoded parts:\n got %+v\nwant %+v", parts, want)
	}
	text := string(body)
	if len(boundary) < 32 || !strings.HasPrefix(text, "--"+boundary+"\r\n") || !strings.HasSuffix(text, "\r\n--"+boundary+"--\r\n") || strings.Contains(text, "X-Injected") || strings.Count(text, "--"+boundary) != len(want)+1 {
		t.Fatalf("encoded body is not canonical: %q", text[:min(len(text), 200)])
	}
	if string(source.Files[0].Data) != pixels || source.Files[0].Filename != "harbour.png" {
		t.Fatal("encoding changed the source upload")
	}
	again, plain := source.Encode(nil)
	other, untouched := decodeUpload(t, again, plain)
	if other == boundary {
		t.Fatal("two encodings share one boundary")
	}
	if len(untouched) != len(want) || untouched[2].filename != "harbour.png" || untouched[2].data != pixels || untouched[2].kind != "image/png" {
		t.Fatalf("encoding without a replacement changed the files: %+v", untouched)
	}
	empty, nothing := (&Upload{}).Encode(nil)
	if marker, none := decodeUpload(t, empty, nothing); len(none) != 0 || string(nothing) != "--"+marker+"--\r\n" {
		t.Fatalf("empty upload is not an empty multipart body: %q", nothing)
	}
}

func TestUploadEncodeRoundTripsThroughTheEngine(t *testing.T) {
	s := snapshot(t)
	first := s.Decide(upload("/images", textPart("title", "Harbour at dawn")+image("harbour at dawn.png")+closing))
	if first.Action != "allow" || first.Upload == nil {
		t.Fatalf("valid upload was rejected: %+v", first)
	}
	contentType, body := first.Upload.Encode(nil)
	second := s.Decide(post("/images", contentType, string(body)))
	if second.Action != "allow" || second.Upload == nil {
		t.Fatalf("canonical body was rejected: %+v", second)
	}
	if !reflect.DeepEqual(second.Upload.Fields, first.Upload.Fields) || second.Upload.Files[0].Filename != "upload.png" || second.Upload.Files[0].Type != "image/png" || !bytes.Equal(second.Upload.Files[0].Data, first.Upload.Files[0].Data) {
		t.Fatalf("canonical body does not carry the same upload: %+v", second.Upload)
	}
}

func TestFileLimitsAndUploadOptionsComeFromPolicy(t *testing.T) {
	s := uploadSnapshot(t)
	limits, ok := s.FileLimits("images-v1", "image")
	want := policy.File{Name: "image", Required: true, Types: []string{"image/jpeg", "image/png"}, MaxBytes: 5 << 20, MaxPixels: 16_000_000, MaxWidth: 8000, MaxHeight: 8000}
	if !ok || !reflect.DeepEqual(limits, want) {
		t.Fatalf("unexpected file limits: %+v %v", limits, ok)
	}
	if back, ok := s.FileLimits("documents-v1", "back"); !ok || back.Required || back.MaxBytes != 2048 || !reflect.DeepEqual(back.Types, []string{"image/png"}) {
		t.Fatalf("unexpected optional file limits: %+v %v", back, ok)
	}
	for _, target := range [][2]string{{"images-v1", "title"}, {"images-v1", "missing"}, {"orders-create-v1", "sku"}, {"search-v1", "image"}, {"unknown", "image"}} {
		if found, ok := s.FileLimits(target[0], target[1]); ok || found.Name != "" {
			t.Errorf("%s %s reports file limits: %+v", target[0], target[1], found)
		}
	}
	if options, ok := s.UploadOptions("images-v1"); !ok || options != (policy.Upload{AsyncOverBytes: 1 << 20, JobTTLSeconds: 120}) {
		t.Fatalf("unexpected upload options: %+v %v", options, ok)
	}
	for _, id := range []string{"documents-v1", "orders-create-v1", "search-v1", "unknown"} {
		if options, ok := s.UploadOptions(id); ok || options != (policy.Upload{}) {
			t.Errorf("%s reports upload options: %+v", id, options)
		}
	}
}

func TestFileRefusedTurnsAnAllowedUploadIntoARefusal(t *testing.T) {
	s := uploadSnapshot(t)
	allowed := s.Decide(upload("/documents", filePart("back", "back.png", "image/png", pixels)+filePart("front", "front.png", "image/png", pixels)+closing))
	if allowed.Action != "allow" || allowed.Upload == nil || len(allowed.Upload.Files) != 2 {
		t.Fatalf("valid upload was rejected: %+v", allowed)
	}
	unsafe := s.FileRefused(allowed, 1, "FILE_CONTENT_UNSAFE", "security")
	if unsafe.Action != "block" || unsafe.WouldAction != "block" || unsafe.Origin != "security" || unsafe.Severity != "HIGH" || unsafe.ReasonCode != "FILE_CONTENT_UNSAFE" || unsafe.Field != "body.back" || unsafe.ClientStatus != 403 || unsafe.Family != "file_upload" || unsafe.RuleID == "" {
		t.Fatalf("unexpected security refusal: %+v", unsafe)
	}
	invalid := s.FileRefused(allowed, 0, "FILE_CONTENT_INVALID", "validation")
	if invalid.Action != "block" || invalid.WouldAction != "block" || invalid.Origin != "validation" || invalid.Severity != "LOW" || invalid.ReasonCode != "FILE_CONTENT_INVALID" || invalid.Field != "body.front" || invalid.ClientStatus != 422 || invalid.Family != "" || invalid.RuleID == "" {
		t.Fatalf("unexpected validation refusal: %+v", invalid)
	}
	for _, refused := range []Decision{unsafe, invalid} {
		if refused.DecisionID != allowed.DecisionID || refused.PolicyVersion != allowed.PolicyVersion || refused.RequestID != allowed.RequestID || refused.RouteID != "documents-v1" || refused.Mode != "enforce" || refused.ModelState != allowed.ModelState {
			t.Fatalf("refusal lost the identity of the decision: %+v", refused)
		}
	}
	if allowed.Action != "allow" || allowed.ReasonCode != "POLICY_OK" {
		t.Fatalf("refusal changed the original decision: %+v", allowed)
	}
	observed := s.Decide(upload("/avatars", filePart("avatar", "avatar.png", "image/png", pixels)+closing))
	if observed.Action != "allow" || observed.Upload == nil {
		t.Fatalf("valid observe upload was rejected: %+v", observed)
	}
	for class, origin := range map[string]string{"security": "security", "validation": "validation"} {
		would := s.FileRefused(observed, 0, "FILE_CONTENT_UNSAFE", class)
		if would.Mode != "observe" || would.Action != "allow" || would.WouldAction != "block" || would.ClientStatus != 0 || would.Origin != origin || would.ReasonCode != "FILE_CONTENT_UNSAFE" || would.Field != "body.avatar" || would.DecisionID != observed.DecisionID || would.PolicyVersion != observed.PolicyVersion {
			t.Fatalf("unexpected observe refusal for %s: %+v", class, would)
		}
	}
	if outside := s.FileRefused(allowed, 7, "FILE_CONTENT_INVALID", "validation"); outside.Action != "block" || outside.Field != "body" || outside.ClientStatus != 422 {
		t.Fatalf("refusal for an unknown file index is not a plain body refusal: %+v", outside)
	}
}

func megabyteUpload() string {
	source := rand.New(rand.NewPCG(10, 2026))
	data := make([]byte, 1<<20-512)
	for index := range data {
		data[index] = byte(source.Uint32())
	}
	return textPart("title", "Harbour at dawn") + filePart("image", "harbour.png", "image/png", string(data)) + closing
}

func BenchmarkDecideMultipartUpload1MiB(b *testing.B) {
	s := snapshot(b)
	body := megabyteUpload()
	req := upload("/images", body)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if d := s.Decide(req); d.Action != "allow" || d.Upload == nil {
			b.Fatal(d)
		}
	}
}

func BenchmarkMultipartEncode1MiB(b *testing.B) {
	s := snapshot(b)
	d := s.Decide(upload("/images", megabyteUpload()))
	if d.Upload == nil {
		b.Fatal(d)
	}
	b.SetBytes(int64(len(d.Upload.Files[0].Data)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, body := d.Upload.Encode(nil); len(body) < 1<<20-512 {
			b.Fatal(len(body))
		}
	}
}

func standardParts(body []byte) ([]decodedPart, bool) {
	reader := multipart.NewReader(bytes.NewReader(body), edge)
	var out []decodedPart
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return out, true
		}
		if err != nil {
			return nil, false
		}
		data, err := io.ReadAll(part)
		if err != nil {
			return nil, false
		}
		_, params, _ := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
		out = append(out, decodedPart{name: part.FormName(), filename: params["filename"], data: string(data)})
	}
}

func TestMultipartReaderNeverDisagreesWithTheStandardReader(t *testing.T) {
	seeds := []string{
		textPart("title", "Harbour at dawn") + image("harbour.png") + closing,
		rawPart("Content-Disposition: form-data; name=title", "Harbour") + filePart("image", "a b.png", "image/png; q=1", "one\r\n--two\r\n") + closing,
		rawPart("content-disposition: form-data; name=\"image\"; filename=\"harbour.jpg\"\r\nContent-Type: image/jpeg\r\nContent-Length: 4", "data") + textPart("title", "") + closing,
		filePart("front", "front.png", "image/png", "front") + filePart("back", "back.png", "image/png", "") + strings.TrimSuffix(closing, "\r\n"),
	}
	alphabet := []byte("\r\n-\";= :\\a/*\x00\xff\t")
	source := rand.New(rand.NewPCG(7, 1010))
	accepted, changed := 0, 0
	for round := range 60000 {
		seed := seeds[round%len(seeds)]
		body := []byte(seed)
		for range 1 + source.IntN(3) {
			at := source.IntN(len(body))
			switch source.IntN(5) {
			case 0:
				body[at] = alphabet[source.IntN(len(alphabet))]
			case 1:
				body = slices.Insert(body, at, alphabet[source.IntN(len(alphabet))])
			case 2:
				body = slices.Delete(body, at, at+1)
			case 3:
				end := min(len(body), at+1+source.IntN(40))
				body = slices.Insert(body, at, slices.Clone(body[at:end])...)
			case 4:
				end := min(len(body), at+1+source.IntN(40))
				body = slices.Delete(body, at, end)
			}
			if len(body) == 0 {
				break
			}
		}
		parts, ok := readParts(body, edge)
		if !ok || len(body) == 0 || slices.ContainsFunc(parts, func(item part) bool { return item.file && !fileName(item.filename) }) {
			continue
		}
		accepted++
		if string(body) != seed {
			changed++
		}
		standard, readable := standardParts(body)
		if !readable || len(standard) != len(parts) {
			t.Fatalf("accepted body is read differently by the standard reader: %q", body)
		}
		for index, item := range parts {
			other := standard[index]
			if item.name != other.name || string(item.data) != other.data || item.filename != other.filename {
				t.Fatalf("part %d of an accepted body differs from the standard reader: %q / %q in %q", index, item.name, other.name, body)
			}
		}
	}
	if accepted < 2000 || changed < 500 {
		t.Fatalf("mutations did not exercise the reader: %d accepted, %d changed", accepted, changed)
	}
}
