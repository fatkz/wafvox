package stage10

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
)

type jobView struct {
	JobID        string `json:"job_id"`
	State        string `json:"state"`
	Reason       string `json:"reason"`
	OriginStatus int    `json:"origin_status"`
	StatusURL    string `json:"status_url"`
}

func visitor(t *testing.T, c *client) *client {
	t.Helper()
	first := c.with(map[string]string{"Accept": "text/html,application/xhtml+xml", "Sec-Fetch-Mode": "navigate"}).send(http.MethodGet, "/catalog.json", "", nil)
	cookie := kit.SessionCookie(first)
	if first.Status != 200 || cookie == "" {
		t.Fatalf("no session was issued: %d %v", first.Status, first.Header.Values("Set-Cookie"))
	}
	return c.with(map[string]string{"Cookie": cookie})
}

func await(t *testing.T, c *client, url string, done func(jobView) bool) jobView {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		reply := c.send(http.MethodGet, url, "", nil)
		var view jobView
		if reply.Status == 200 {
			if err := json.Unmarshal(reply.Body, &view); err != nil {
				t.Fatalf("job status is not JSON: %s", reply.Body)
			}
			if done(view) {
				return view
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("job did not finish: %d %s", reply.Status, reply.Body)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func drained(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		files, jobs := kit.AgentGauge(t, "waf_upload_held_files"), kit.AgentGauge(t, "waf_upload_held_jobs")
		if files == 0 && jobs == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("held uploads were not removed: %v files, %v jobs", files, jobs)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestLargeUploadIsHeldAndForwardedOnlyAfterProcessing(t *testing.T) {
	picture := noise(700, 700, 21)
	sent := annotatedPNG(t, picture)
	if len(sent) < 1<<20 {
		t.Fatalf("test image is too small to be held: %d", len(sent))
	}
	names := []string{}
	for name := range fronts(t) {
		names = append(names, name)
	}
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		owner := visitor(t, c)
		reply := owner.upload("Held", "large.png", "image/png", sent)
		var accepted jobView
		kit.JSON(t, reply, &accepted)
		if reply.Status != http.StatusAccepted || accepted.State != "queued" || !strings.HasPrefix(accepted.JobID, "upl_") || accepted.StatusURL != "/.well-known/waf/uploads/"+accepted.JobID || reply.Header.Get("Location") != accepted.StatusURL || reply.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("accepted answer: %d %s %v", reply.Status, reply.Body, reply.Header)
		}
		record := kit.AgentRecord(t, reply.Header.Get("X-Request-Id"))
		if record.Applied != "queued" || record.HTTPStatus != http.StatusAccepted || record.UploadJob != accepted.JobID || record.UploadState != "queued" {
			t.Fatalf("decision record: %+v", record)
		}
		for label, other := range map[string]*client{"no session": c, "another session": visitor(t, c)} {
			if label == "no session" {
				continue
			}
			if denied := other.send(http.MethodGet, accepted.StatusURL, "", nil); denied.Status != http.StatusNotFound || bytes.Contains(denied.Body, []byte(accepted.JobID)) {
				t.Fatalf("%s can read the job: %d %s", label, denied.Status, denied.Body)
			}
		}
		done := await(t, owner, accepted.StatusURL, func(view jobView) bool { return view.State != "queued" && view.State != "processing" })
		if done.State != "forwarded" || done.OriginStatus != http.StatusCreated || done.Reason != "" || done.JobID != accepted.JobID {
			t.Fatalf("finished job: %+v", done)
		}
		for name, base := range fronts(t) {
			elsewhere := (&client{t: t, base: base, headers: owner.headers}).send(http.MethodGet, accepted.StatusURL, "", nil)
			if elsewhere.Status != 200 || !bytes.Contains(elsewhere.Body, []byte(`"state":"forwarded"`)) {
				t.Fatalf("job status through %s: %d %s", name, elsewhere.Status, elsewhere.Body)
			}
		}
		if missing := owner.send(http.MethodGet, "/.well-known/waf/uploads/upl_"+strings.Repeat("0", 40), "", nil); missing.Status != http.StatusNotFound {
			t.Fatalf("unknown job: %d", missing.Status)
		}
		uploads := kit.ShopUploads(t)
		if len(uploads) != 1 || uploads[0].Title != "Held" || uploads[0].Width != 700 || uploads[0].Height != 700 || uploads[0].SHA256 == digest(sent) {
			t.Fatalf("origin upload record: %+v", uploads)
		}
		received := kit.ShopLastUpload(t)
		if bytes.Contains(received, []byte(hiddenNote)) {
			t.Fatal("metadata of the held file reached the origin")
		}
		decoded, err := png.Decode(bytes.NewReader(received))
		if err != nil || decoded.Bounds() != picture.Bounds() {
			t.Fatalf("origin file: %v", err)
		}
		drained(t)
	})
	if len(names) != 2 {
		t.Fatalf("expected two entry servers, found %v", names)
	}
}

func TestHeldUploadWithActiveContentIsRejectedAndNeverForwarded(t *testing.T) {
	sent := append(encodePNG(t, noise(700, 700, 22)), "<script>alert(1)</script>"...)
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		reply := c.upload("", "large.png", "image/png", sent)
		var accepted jobView
		kit.JSON(t, reply, &accepted)
		if reply.Status != http.StatusAccepted {
			t.Fatalf("accepted answer: %d %s", reply.Status, reply.Body)
		}
		done := await(t, c, accepted.StatusURL, func(view jobView) bool { return view.State != "queued" && view.State != "processing" })
		if done.State != "rejected" || done.Reason != "FILE_TRAILING_DATA" || done.OriginStatus != 0 {
			t.Fatalf("finished job: %+v", done)
		}
		if seen := kit.ShopCounter(t).Routes["POST /images"]; seen != 0 {
			t.Fatalf("a rejected file reached the origin %d times", seen)
		}
		drained(t)
	})
}

func TestHeldUploadThatCannotBeDecodedIsRejectedWithItsReason(t *testing.T) {
	good := encodePNG(t, noise(700, 700, 23))
	broken := append([]byte{}, good[:len(good)-4096]...)
	each(t, func(t *testing.T, c *client) {
		kit.ResetShopCounter(t)
		reply := c.upload("", "large.png", "image/png", broken)
		var accepted jobView
		kit.JSON(t, reply, &accepted)
		if reply.Status != http.StatusAccepted {
			t.Fatalf("accepted answer: %d %s", reply.Status, reply.Body)
		}
		done := await(t, c, accepted.StatusURL, func(view jobView) bool { return view.State != "queued" && view.State != "processing" })
		if done.State != "rejected" || done.Reason != "FILE_DECODE_FAILED" {
			t.Fatalf("finished job: %+v", done)
		}
		if seen := kit.ShopCounter(t).Routes["POST /images"]; seen != 0 {
			t.Fatalf("a rejected file reached the origin %d times", seen)
		}
		drained(t)
	})
}
