package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/imagecheck"
	"wafcore/internal/policy"
	"wafcore/internal/quarantine"
	"wafcore/internal/starter"
)

type fakeSanitizer struct {
	mu      sync.Mutex
	calls   []string
	problem *imagecheck.Problem
	failure error
	gate    chan struct{}
}

func (f *fakeSanitizer) Sanitize(ctx context.Context, filename, declared string, data []byte, limits imagecheck.Limits) (imagecheck.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, filename+"|"+declared)
	problem, failure, gate := f.problem, f.failure, f.gate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return imagecheck.Result{}, ctx.Err()
		}
	}
	if failure != nil {
		return imagecheck.Result{}, failure
	}
	if problem != nil {
		return imagecheck.Result{}, problem
	}
	if limits.MaxBytes != 4096 || limits.MaxPixels != 1_000_000 || limits.MaxWidth != 2000 || limits.MaxHeight != 2000 || strings.Join(limits.Types, ",") != "image/jpeg,image/png" {
		return imagecheck.Result{}, errors.New("route limits did not reach the sanitizer")
	}
	return imagecheck.Result{Type: "image/png", Width: 4, Height: 3, Data: append([]byte("CLEAN:"), bytes.ToUpper(data)...)}, nil
}

func (f *fakeSanitizer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type received struct {
	mu     sync.Mutex
	files  [][]byte
	types  []string
	names  []string
	titles []string
	bodies [][]byte
	status int
}

func (r *received) handler(w http.ResponseWriter, req *http.Request) {
	raw, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, raw)
	_, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err == nil {
		reader := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
		for {
			part, err := reader.NextPart()
			if err != nil {
				break
			}
			data, _ := io.ReadAll(part)
			if part.FileName() == "" {
				r.titles = append(r.titles, string(data))
				continue
			}
			r.files, r.types, r.names = append(r.files, data), append(r.types, part.Header.Get("Content-Type")), append(r.names, part.FileName())
		}
	}
	w.Header().Set("Content-Type", "application/json")
	status := r.status
	if status == 0 {
		status = http.StatusCreated
	}
	w.WriteHeader(status)
	io.WriteString(w, `{"id":"img-1"}`)
}

func (r *received) seen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bodies)
}

type uploadWorld struct {
	g        *Gateway
	origin   *received
	clean    *fakeSanitizer
	store    *quarantine.Store
	dir      string
	clock    *stepClock
	enforcer *recordingEnforcer
}

type stepClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func uploadGateway(t *testing.T, withUploads bool) *uploadWorld {
	t.Helper()
	bundle, err := starter.Bundle()
	if err != nil {
		t.Fatal(err)
	}
	file := policy.File{Name: "image", Required: true, Types: []string{"image/jpeg", "image/png"}, MaxBytes: 4096, MaxPixels: 1_000_000, MaxWidth: 2000, MaxHeight: 2000}
	shortest, longest := 1, 40
	title := policy.Param{Name: "title", Type: "string", MinLength: &shortest, MaxLength: &longest, Deny: []string{"html_tag", "control"}}
	body := func(async *policy.Upload) *policy.Body {
		return &policy.Body{Kind: policy.BodyMultipart, MaxBytes: 16384, Required: true, Additional: "reject", Fields: []policy.Param{title}, Files: []policy.File{file}, Upload: async}
	}
	post := func(id, path, mode string, async *policy.Upload) policy.Route {
		return policy.Route{ID: id, Method: "POST", Path: path, Mode: mode, AdditionalQuery: "reject", Query: []policy.Param{}, Body: body(async)}
	}
	bundle.Routes = append(bundle.Routes,
		post("photo-v1", "/photo", "enforce", nil),
		post("watch-v1", "/watch", "observe", nil),
		post("later-v1", "/later", "enforce", &policy.Upload{AsyncOverBytes: 1024, JobTTLSeconds: 60}),
	)
	snap, err := engine.Compile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snap.Close)
	world := &uploadWorld{origin: &received{}, clean: &fakeSanitizer{}, clock: &stepClock{now: time.Date(2027, 5, 2, 10, 0, 0, 0, time.UTC)}, enforcer: &recordingEnforcer{}}
	server := httptest.NewServer(http.HandlerFunc(world.origin.handler))
	t.Cleanup(server.Close)
	target, _ := url.Parse(server.URL)
	opts := Options{Target: target, Transport: server.Client().Transport, RecordCapacity: 64, Now: world.clock.Now, Enforcer: world.enforcer}
	if withUploads {
		world.dir = filepath.Join(t.TempDir(), "held")
		world.store, err = quarantine.Open(quarantine.Config{Dir: world.dir, Scope: "demo/test", Meta: quarantine.NewMemoryMeta(), Now: world.clock.Now})
		if err != nil {
			t.Fatal(err)
		}
		opts.Uploads = &Uploads{Sanitizer: world.clean, Store: world.store, Workers: 1}
	}
	world.g, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	world.g.Swap(snap)
	return world
}

func uploadBody(t *testing.T, title string, file []byte, declared string) (string, []byte) {
	t.Helper()
	var body bytes.Buffer
	body.WriteString("--edge\r\n")
	if title != "" {
		body.WriteString("Content-Disposition: form-data; name=\"title\"\r\n\r\n" + title + "\r\n--edge\r\n")
	}
	body.WriteString("Content-Disposition: form-data; name=\"image\"; filename=\"holiday photo.png\"\r\nContent-Type: " + declared + "\r\n\r\n")
	body.Write(file)
	body.WriteString("\r\n--edge--\r\n")
	return "multipart/form-data; boundary=edge", body.Bytes()
}

func (w *uploadWorld) post(t *testing.T, path, title string, file []byte, mutate func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	kind, body := uploadBody(t, title, file, "image/png")
	return send(w.g, "POST", path, func(r *http.Request) {
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", kind)
		if mutate != nil {
			mutate(r)
		}
	})
}

func TestCleanUploadReachesTheOriginOnlyInReEncodedForm(t *testing.T) {
	w := uploadGateway(t, true)
	rec := w.post(t, "/photo", "Summer", []byte("original bytes"), nil)
	if rec.Code != http.StatusCreated || rec.Body.String() != `{"id":"img-1"}` {
		t.Fatalf("clean upload: %d %s", rec.Code, rec.Body)
	}
	o := w.origin
	if len(o.files) != 1 || string(o.files[0]) != "CLEAN:ORIGINAL BYTES" || o.types[0] != "image/png" || len(o.titles) != 1 || o.titles[0] != "Summer" {
		t.Fatalf("origin received: files %q types %v titles %v", o.files, o.types, o.titles)
	}
	if o.names[0] != "upload.png" {
		t.Fatalf("client file name reached the origin unchanged: %q", o.names[0])
	}
	if bytes.Contains(o.bodies[0], []byte("original bytes")) || bytes.Contains(o.bodies[0], []byte("--edge")) {
		t.Fatal("bytes of the client's own encoding reached the origin")
	}
	record, _ := w.g.records.get(rec.Header().Get("X-Request-Id"))
	if record.Applied != "allow" || record.ReasonCode != engine.ReasonOK || record.UploadFiles != 1 || record.UploadState != "clean" {
		t.Fatalf("decision record: %+v", record)
	}
	if !strings.Contains(scrape(w.g), `waf_upload_files_total{result="clean"} 1`) {
		t.Fatal("clean file is not counted")
	}
}

func TestRefusedFilesNeverReachTheOrigin(t *testing.T) {
	cases := []struct {
		name    string
		problem *imagecheck.Problem
		status  int
		origin  string
	}{
		{"content cannot be decoded", &imagecheck.Problem{Code: imagecheck.CodeFileDecodeFailed, Class: imagecheck.ClassValidation}, 422, engine.OriginValidation},
		{"too many pixels", &imagecheck.Problem{Code: imagecheck.CodeFilePixelsExceeded, Class: imagecheck.ClassValidation}, 422, engine.OriginValidation},
		{"processing ran out of time", &imagecheck.Problem{Code: imagecheck.CodeFileTimeout, Class: imagecheck.ClassValidation}, 422, engine.OriginValidation},
		{"declared type differs from the content", &imagecheck.Problem{Code: imagecheck.CodeFileTypeMismatch, Class: imagecheck.ClassValidation}, 422, engine.OriginValidation},
		{"active content under an image name", &imagecheck.Problem{Code: imagecheck.CodeFileDisguised, Class: imagecheck.ClassSecurity}, 403, engine.OriginSecurity},
		{"data after the image", &imagecheck.Problem{Code: imagecheck.CodeFileTrailingData, Class: imagecheck.ClassSecurity}, 403, engine.OriginSecurity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := uploadGateway(t, true)
			w.clean.problem = tc.problem
			rec := w.post(t, "/photo", "Summer", []byte("payload"), nil)
			var problem struct {
				Error string `json:"error"`
				Code  string `json:"code"`
				Field string `json:"field"`
			}
			if rec.Code != tc.status || json.Unmarshal(rec.Body.Bytes(), &problem) != nil {
				t.Fatalf("refusal: %d %s", rec.Code, rec.Body)
			}
			if tc.origin == engine.OriginValidation && (problem.Code != tc.problem.Code || problem.Field != "body.image") {
				t.Fatalf("a validation refusal does not tell the client what to fix: %s", rec.Body)
			}
			if tc.origin == engine.OriginSecurity && (problem.Code != "" || problem.Field != "" || problem.Error != "forbidden") {
				t.Fatalf("a security refusal describes the finding to the client: %s", rec.Body)
			}
			if w.origin.seen() != 0 {
				t.Fatal("a refused file reached the origin")
			}
			record, _ := w.g.records.get(rec.Header().Get("X-Request-Id"))
			if record.Origin != tc.origin || record.Applied != "block" || record.ReasonCode != tc.problem.Code || record.Field != "body.image" || record.UploadState != "refused" {
				t.Fatalf("decision record: %+v", record)
			}
			if w.enforcer.last.Origin != tc.origin {
				t.Fatalf("enforcement saw origin %q, want %q", w.enforcer.last.Origin, tc.origin)
			}
		})
	}
}

func TestProcessingFailureIsNeitherForwardedNorHeldAgainstTheClient(t *testing.T) {
	w := uploadGateway(t, true)
	w.clean.failure = errors.New("worker could not start")
	rec := w.post(t, "/photo", "", []byte("payload"), nil)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || w.origin.seen() != 0 {
		t.Fatalf("processing failure: %d %v, origin saw %d", rec.Code, rec.Header(), w.origin.seen())
	}
	if w.enforcer.count != 0 {
		t.Fatal("a processing failure was reported as a client offence")
	}
	record, _ := w.g.records.get(rec.Header().Get("X-Request-Id"))
	if record.Applied != "unavailable" || record.UploadState != "failed" {
		t.Fatalf("decision record: %+v", record)
	}
	bare := uploadGateway(t, false)
	rec = bare.post(t, "/photo", "", []byte("payload"), nil)
	if rec.Code != http.StatusServiceUnavailable || bare.origin.seen() != 0 {
		t.Fatalf("upload without a configured sanitizer: %d, origin saw %d", rec.Code, bare.origin.seen())
	}
}

func TestObserveModeForwardsTheOriginalAndRecordsTheFinding(t *testing.T) {
	w := uploadGateway(t, true)
	w.clean.problem = &imagecheck.Problem{Code: imagecheck.CodeFileTrailingData, Class: imagecheck.ClassSecurity}
	rec := w.post(t, "/watch", "Summer", []byte("payload"), nil)
	if rec.Code != http.StatusCreated || len(w.origin.files) != 1 || string(w.origin.files[0]) != "payload" || !bytes.Contains(w.origin.bodies[0], []byte("--edge")) {
		t.Fatalf("observe mode changed the request: %d %q", rec.Code, w.origin.files)
	}
	record, _ := w.g.records.get(rec.Header().Get("X-Request-Id"))
	if record.Action != engine.ActionAllow || record.WouldAction != engine.ActionBlock || record.ReasonCode != imagecheck.CodeFileTrailingData || record.Applied != "allow" {
		t.Fatalf("decision record: %+v", record)
	}
}

func statusOf(t *testing.T, w *uploadWorld, url string, mutate func(*http.Request)) (int, map[string]any) {
	t.Helper()
	rec := send(w.g, "GET", url, mutate)
	out := map[string]any{}
	json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("job status may be cached: %v", rec.Header())
	}
	return rec.Code, out
}

func awaitState(t *testing.T, w *uploadWorld, url, want string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, view := statusOf(t, w, url, nil)
		if code == 200 && view["state"] == want {
			return view
		}
		if time.Now().After(deadline) {
			t.Fatalf("job did not reach %s: %d %v", want, code, view)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLargeUploadIsAcceptedHeldAndForwardedLater(t *testing.T) {
	w := uploadGateway(t, true)
	gate := make(chan struct{})
	w.clean.gate = gate
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.g.Run(ctx)
	large := bytes.Repeat([]byte("p"), 2000)
	rec := w.post(t, "/later", "Winter", large, nil)
	var accepted struct {
		JobID     string `json:"job_id"`
		State     string `json:"state"`
		StatusURL string `json:"status_url"`
	}
	if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), &accepted) != nil || accepted.State != "queued" || accepted.StatusURL != "/.well-known/waf/uploads/"+accepted.JobID || rec.Header().Get("Location") != accepted.StatusURL || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("accepted answer: %d %s %v", rec.Code, rec.Body, rec.Header())
	}
	if w.origin.seen() != 0 {
		t.Fatal("the origin was called before the file was processed")
	}
	record, _ := w.g.records.get(rec.Header().Get("X-Request-Id"))
	if record.Applied != "queued" || record.HTTPStatus != http.StatusAccepted || record.UploadState != "queued" || record.UploadJob != accepted.JobID {
		t.Fatalf("decision record: %+v", record)
	}
	if code, _ := statusOf(t, w, accepted.StatusURL, func(r *http.Request) { r.RemoteAddr = "198.51.100.7:5000" }); code != http.StatusNotFound {
		t.Fatalf("another client can read the job: %d", code)
	}
	if code, _ := statusOf(t, w, "/.well-known/waf/uploads/upl_"+strings.Repeat("0", 40), nil); code != http.StatusNotFound {
		t.Fatalf("unknown job: %d", code)
	}
	if rec := send(w.g, "POST", accepted.StatusURL, nil); rec.Code == http.StatusOK {
		t.Fatalf("job status accepts other methods: %d", rec.Code)
	}
	close(gate)
	view := awaitState(t, w, accepted.StatusURL, "forwarded")
	if view["origin_status"] != float64(http.StatusCreated) || view["job_id"] != accepted.JobID {
		t.Fatalf("finished job: %v", view)
	}
	if _, leaked := view["owner_digest"]; leaked {
		t.Fatalf("job view exposes internal fields: %v", view)
	}
	o := w.origin
	o.mu.Lock()
	delivered := len(o.files) == 1 && string(o.files[0]) == "CLEAN:"+strings.Repeat("P", 2000) && o.titles[0] == "Winter"
	o.mu.Unlock()
	if !delivered {
		t.Fatal("origin did not receive exactly the re-encoded file and the title")
	}
	if jobs, size := w.store.Stats(); jobs != 0 || size != 0 {
		t.Fatalf("held file was not removed after forwarding: %d %d", jobs, size)
	}
	small := w.post(t, "/later", "", []byte("tiny"), nil)
	if small.Code != http.StatusCreated {
		t.Fatalf("a small upload on the same route was not handled at once: %d", small.Code)
	}
}

func TestRejectedAndExpiredJobsNeverReachTheOrigin(t *testing.T) {
	w := uploadGateway(t, true)
	w.clean.problem = &imagecheck.Problem{Code: imagecheck.CodeFileTrailingData, Class: imagecheck.ClassSecurity}
	ctx, cancel := context.WithCancel(context.Background())
	go w.g.Run(ctx)
	rec := w.post(t, "/later", "", bytes.Repeat([]byte("p"), 2000), nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("accepted: %d %s", rec.Code, rec.Body)
	}
	view := awaitState(t, w, rec.Header().Get("Location"), "rejected")
	if view["reason"] != imagecheck.CodeFileTrailingData || w.origin.seen() != 0 {
		t.Fatalf("rejected job: %v, origin saw %d", view, w.origin.seen())
	}
	deadline := time.Now().Add(2 * time.Second)
	for w.enforcer.total() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if w.enforcer.total() != 1 || w.enforcer.last.Origin != engine.OriginSecurity {
		t.Fatalf("a security finding of a held file was not reported once: %d %+v", w.enforcer.total(), w.enforcer.last)
	}
	cancel()
	idle := uploadGateway(t, true)
	rec = idle.post(t, "/later", "", bytes.Repeat([]byte("p"), 2000), nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("accepted: %d", rec.Code)
	}
	idle.clock.add(61 * time.Second)
	idle.g.Sweep(context.Background())
	code, expired := statusOf(t, idle, rec.Header().Get("Location"), nil)
	if code != 200 || expired["state"] != "expired" || expired["reason"] != "JOB_EXPIRED" {
		t.Fatalf("expired job: %d %v", code, expired)
	}
	if jobs, _ := idle.store.Stats(); jobs != 0 || idle.origin.seen() != 0 {
		t.Fatalf("expired upload was kept or forwarded: %d jobs, origin saw %d", jobs, idle.origin.seen())
	}
}

func TestUploadWithoutAVerifiableOwnerIsProcessedAtOnce(t *testing.T) {
	w := uploadGateway(t, true)
	kind, body := uploadBody(t, "", bytes.Repeat([]byte("p"), 2000), "image/png")
	req := httptest.NewRequest("POST", "/later", bytes.NewReader(body))
	req.Host = "shop.example.com"
	req.Header.Set("Content-Type", kind)
	req.RemoteAddr = "10.0.0.9:4000"
	rec := httptest.NewRecorder()
	w.g.Behind().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || w.origin.seen() != 1 {
		t.Fatalf("upload of a client without a verifiable address: %d %s", rec.Code, rec.Body)
	}
}
