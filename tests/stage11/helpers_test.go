package stage11

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"wafcore/tests/cmd/aisim/sim"
	"wafcore/tests/kit"
)

const (
	acknowledgement = "external-calls-accepted"
	nanoPerToken    = 4
)

type world struct {
	t   *testing.T
	lab *kit.Lab
}

func described(name string, limit int, purpose string) map[string]any {
	return map[string]any{"name": name, "type": "string", "max_length": limit, "deny": []string{"html_tag", "control"}, "purpose": purpose, "review": true}
}

func routes() []map[string]any {
	search := map[string]any{"id": "search-v1", "method": "GET", "path": "/search", "mode": "enforce", "additional_query": "reject", "query": []map[string]any{
		described("q", 100, "Free text product search term"),
		{"name": "page", "type": "integer", "minimum": 1, "maximum": 100},
	}}
	search["query"].([]map[string]any)[0]["required"] = true
	feedback := map[string]any{"id": "feedback-v1", "method": "POST", "path": "/feedback", "mode": "observe", "additional_query": "reject", "query": []any{},
		"body": map[string]any{"kind": "json", "max_bytes": 4096, "required": true, "additional": "reject", "fields": []map[string]any{
			{"name": "rating", "type": "integer", "required": true, "minimum": 1, "maximum": 5},
			described("comment", 40, "Visitor comment about the shop"),
		}}}
	contact := map[string]any{"id": "contact-v1", "method": "POST", "path": "/contact", "mode": "enforce", "additional_query": "reject", "query": []any{},
		"body": map[string]any{"kind": "form", "max_bytes": 4096, "required": true, "additional": "reject", "fields": []map[string]any{
			{"name": "name", "type": "string", "required": true, "min_length": 1, "max_length": 80},
			{"name": "email", "type": "string", "required": true, "max_length": 254},
			described("message", 1000, "Message from a visitor to the shop team"),
		}}}
	images := map[string]any{"id": "images-v1", "method": "POST", "path": "/images", "mode": "enforce", "additional_query": "reject", "query": []any{},
		"body": map[string]any{"kind": "multipart", "max_bytes": 6 << 20, "required": true, "additional": "reject",
			"fields": []map[string]any{described("title", 80, "Caption shown under the uploaded picture")},
			"files":  []map[string]any{{"name": "image", "required": true, "types": []string{"image/png"}, "max_bytes": 5 << 20, "max_pixels": 16_000_000, "max_width": 8000, "max_height": 8000}}}}
	return []map[string]any{search, feedback, contact, images}
}

func publish(t *testing.T, lab *kit.Lab, list []map[string]any) {
	t.Helper()
	for _, item := range list {
		reply := lab.Panel.Do("GET", lab.Policy("/draft"), nil)
		var draft struct {
			Revision int64 `json:"revision"`
		}
		kit.JSON(t, reply, &draft)
		if saved := lab.Panel.Do("PUT", lab.Policy("/draft/routes/"+item["id"].(string)), map[string]any{"revision": draft.Revision, "route": item}); saved.Status != 200 {
			t.Fatalf("could not save route %s: %d %s", item["id"], saved.Status, saved.Body)
		}
	}
	probe := map[string]any{"request": map[string]any{"method": "GET", "path": "/search", "query": []map[string]string{{"name": "q", "value": "book"}}}, "expect_action": "allow"}
	if reply := lab.Panel.Do("PUT", lab.Policy("/tests/product"), probe); reply.Status != 200 {
		t.Fatalf("saving the policy test: %d %s", reply.Status, reply.Body)
	}
	built := lab.Panel.Do("POST", lab.Policy("/versions"), map[string]string{"note": "review test"})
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

func start(t *testing.T) *world {
	t.Helper()
	kit.ModelSimReset(t)
	lab := kit.NewLab(t, "test").Attach()
	lab.ResetEnforcement()
	w := &world{t: t, lab: lab}
	t.Cleanup(func() {
		w.put(map[string]any{"traffic_review": false, "draft_assist": false, "sampling": sampling(0, 0)})
		lab.ResetEnforcement()
		kit.ModelSimReset(t)
	})
	publish(t, lab, routes())
	return w
}

func sampling(random, uncertain int) map[string]any {
	return map[string]any{"enabled": random > 0 || uncertain > 0, "random_per_million": random, "uncertain_per_million": uncertain, "per_minute": 6000, "queue": 512}
}

func (w *world) ai(path string) string {
	return w.lab.Panel.Org("/ai" + path)
}

func (w *world) put(change map[string]any) kit.Reply {
	w.t.Helper()
	return w.lab.Panel.Do("PUT", w.ai("/settings"), change)
}

func (w *world) must(change map[string]any) {
	w.t.Helper()
	if reply := w.put(change); reply.Status != http.StatusOK {
		w.t.Fatalf("settings change refused: %d %s", reply.Status, reply.Body)
	}
}

func (w *world) local() {
	w.t.Helper()
	w.must(map[string]any{"provider": "local", "traffic_review": true, "sampling": sampling(1_000_000, 1_000_000)})
	w.active(true)
}

func (w *world) external(limit string) {
	w.t.Helper()
	w.must(map[string]any{
		"provider": "celeris", "external_calls": true, "acknowledgement": acknowledgement, "privacy_confirmed": true,
		"monthly_cap": limit, "traffic_review": true, "sampling": sampling(1_000_000, 1_000_000),
	})
	w.active(true)
}

type agentReview struct {
	Active bool `json:"active"`
	Stats  struct {
		Offered  uint64 `json:"offered"`
		Accepted uint64 `json:"accepted"`
		Sent     uint64 `json:"sent"`
		Unusable uint64 `json:"unusable"`
	} `json:"stats"`
}

func (w *world) agent() agentReview {
	w.t.Helper()
	reply := w.lab.Admin("GET", "/internal/v1/review", nil)
	if reply.Status != http.StatusOK {
		w.t.Fatalf("agent review state: %d %s", reply.Status, reply.Body)
	}
	var out agentReview
	kit.JSON(w.t, reply, &out)
	return out
}

func (w *world) active(want bool) {
	w.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if w.agent().Active == want {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	w.t.Fatalf("the agent did not switch sampling to %v", want)
}

type sampleView struct {
	ID      string `json:"id"`
	RouteID string `json:"route_id"`
	Trigger string `json:"trigger"`
	Field   struct {
		Name     string `json:"name"`
		Location string `json:"location"`
		Length   int    `json:"length"`
	} `json:"field"`
	Excerpt    string             `json:"excerpt"`
	Redactions int                `json:"redactions"`
	State      string             `json:"state"`
	Scores     map[string]float64 `json:"scores"`
	Provider   string             `json:"provider"`
	Model      string             `json:"model"`
	Cost       string             `json:"cost"`
	ErrorClass string             `json:"error_class"`
	Outline    json.RawMessage    `json:"outline"`
}

func (w *world) samples() ([]sampleView, []byte) {
	w.t.Helper()
	var all []sampleView
	var raw []byte
	after := ""
	for page := 0; page < 20; page++ {
		target := w.ai("/samples?limit=100")
		if after != "" {
			target += "&after=" + url.QueryEscape(after)
		}
		reply := w.lab.Panel.Do("GET", target, nil)
		if reply.Status != http.StatusOK {
			w.t.Fatalf("sample list: %d %s", reply.Status, reply.Body)
		}
		raw = append(raw, reply.Body...)
		var out struct {
			Items []sampleView `json:"items"`
			Next  *string      `json:"next"`
		}
		kit.JSON(w.t, reply, &out)
		all = append(all, out.Items...)
		if out.Next == nil || *out.Next == "" {
			break
		}
		after = *out.Next
	}
	return all, raw
}

func (w *world) settled(count int) []sampleView {
	w.t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	var last []sampleView
	for time.Now().Before(deadline) {
		last, _ = w.samples()
		done := 0
		for _, item := range last {
			if item.State != "queued" && item.State != "reviewing" {
				done++
			}
		}
		if len(last) >= count && done == len(last) {
			return last
		}
		time.Sleep(250 * time.Millisecond)
	}
	states := map[string]int{}
	for _, item := range last {
		states[item.State]++
	}
	w.t.Fatalf("want %d finished samples, have %d with states %v (agent %+v)", count, len(last), states, w.agent())
	return nil
}

func (w *world) settledOrWaiting() []sampleView {
	w.t.Helper()
	items, _ := w.samples()
	return items
}

type status struct {
	Provider       string         `json:"provider"`
	KeyInstalled   bool           `json:"key_installed"`
	Connection     string         `json:"connection"`
	Spent          string         `json:"spent"`
	Unreconciled   string         `json:"unreconciled"`
	Reserved       string         `json:"reserved"`
	Cap            string         `json:"cap"`
	QueueDepth     int            `json:"queue_depth"`
	Reviews        map[string]int `json:"reviews"`
	LastErrorClass *string        `json:"last_error_class"`
}

func (w *world) status() status {
	w.t.Helper()
	reply := w.lab.Panel.Do("GET", w.ai("/status"), nil)
	if reply.Status != http.StatusOK {
		w.t.Fatalf("status: %d %s", reply.Status, reply.Body)
	}
	var out status
	kit.JSON(w.t, reply, &out)
	return out
}

func (w *world) connection(want string) status {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last status
	for time.Now().Before(deadline) {
		last = w.status()
		if last.Connection == want {
			return last
		}
		time.Sleep(200 * time.Millisecond)
	}
	w.t.Fatalf("connection state %q was not reached: %+v", want, last)
	return last
}

func nano(t *testing.T, amount string) int64 {
	t.Helper()
	whole, fraction, _ := strings.Cut(amount, ".")
	fraction = (fraction + "000000000")[:9]
	units, err := strconv.ParseInt(whole, 10, 64)
	if err != nil {
		t.Fatalf("amount %q is not a decimal number", amount)
	}
	parts, err := strconv.ParseInt(fraction, 10, 64)
	if err != nil {
		t.Fatalf("amount %q is not a decimal number", amount)
	}
	return units*1_000_000_000 + parts
}

func (w *world) search(term string) kit.Reply {
	w.t.Helper()
	return w.lab.Send("GET", "/search?q="+url.QueryEscape(term), nil, nil)
}

func (w *world) feedback(comment string) kit.Reply {
	w.t.Helper()
	body, _ := json.Marshal(map[string]any{"rating": 4, "comment": comment})
	return w.lab.Send("POST", "/feedback", bytes.NewReader(body), map[string]string{"Content-Type": "application/json"})
}

func decisionCalls(state sim.State) int {
	return state.Calls[sim.EndpointDecision]
}

func totalCalls(state sim.State) int {
	total := 0
	for _, count := range state.Calls {
		total += count
	}
	return total
}

func awaitCalls(t *testing.T, endpoint string, want int, limit time.Duration) sim.State {
	t.Helper()
	deadline := time.Now().Add(limit)
	var last sim.State
	for time.Now().Before(deadline) {
		last = kit.ModelSimState(t, 0)
		if last.Calls[endpoint] >= want {
			return last
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("want %d %s calls at the provider, saw %v", want, endpoint, last.Calls)
	return last
}

func picture(t *testing.T, side int, seed int64) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, side, side))
	rand.New(rand.NewSource(seed)).Read(img.Pix)
	for y := 0; y < side; y++ {
		for x := 0; x < side; x++ {
			c := img.NRGBAAt(x, y)
			img.SetNRGBA(x, y, color.NRGBA{R: c.R, G: c.G, B: c.B, A: 255})
		}
	}
	var out bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&out, img); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func (w *world) upload(title, filename string, data []byte) kit.Reply {
	w.t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("title", title); err != nil {
		w.t.Fatal(err)
	}
	header := textproto.MIMEHeader{}
	header.Set("Content-Disposition", `form-data; name="image"; filename="`+filename+`"`)
	header.Set("Content-Type", "image/png")
	part, err := writer.CreatePart(header)
	if err != nil {
		w.t.Fatal(err)
	}
	part.Write(data)
	writer.Close()
	return w.lab.Send("POST", "/images", &body, map[string]string{"Content-Type": writer.FormDataContentType()})
}
