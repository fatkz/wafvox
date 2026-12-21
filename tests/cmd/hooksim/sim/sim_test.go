package sim

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type rig struct {
	t      *testing.T
	sim    *Sim
	server *httptest.Server
	client *http.Client
	clock  *clock
	value  string
}

func material(tag string) string {
	return "whsec" + "_" + strings.Repeat(tag, 24)
}

func build(t *testing.T, opts Options, hook bool) *rig {
	t.Helper()
	r := &rig{t: t, clock: &clock{now: time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)}, value: opts.Secret}
	opts.Now = r.clock.Now
	made, err := New(opts)
	if err != nil {
		t.Fatalf("simulator could not be built: %v", err)
	}
	r.sim = made
	r.server = httptest.NewUnstartedServer(made.Handler())
	if hook {
		r.server.Config.ConnContext = made.ConnContext
	}
	r.server.StartTLS()
	t.Cleanup(r.server.Close)
	r.client = r.server.Client()
	r.client.Timeout = 10 * time.Second
	r.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return r
}

func start(t *testing.T) *rig {
	return build(t, Options{Secret: material("a")}, true)
}

func reference(value string, stamp int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(value))
	mac.Write([]byte(strconv.FormatInt(stamp, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return SignatureScheme + "=" + hex.EncodeToString(mac.Sum(nil))
}

type sent struct {
	status int
	body   string
	header http.Header
	err    error
}

func (r *rig) post(path string, header map[string]string, body []byte) sent {
	r.t.Helper()
	request, err := http.NewRequest(http.MethodPost, r.server.URL+path, io.NopCloser(bytes.NewReader(body)))
	if err != nil {
		r.t.Fatal(err)
	}
	request.ContentLength = int64(len(body))
	for name, value := range header {
		request.Header.Set(name, value)
	}
	response, err := r.client.Do(request)
	if err != nil {
		return sent{err: err}
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	return sent{status: response.StatusCode, body: string(raw), header: response.Header}
}

func (r *rig) deliver(key string, body []byte) sent {
	r.t.Helper()
	stamp := r.clock.Now().Unix()
	return r.post(PathHook, map[string]string{
		"Content-Type": "application/json", HeaderTimestamp: strconv.FormatInt(stamp, 10), HeaderSignature: reference(r.value, stamp, body),
		HeaderIdempotency: key, HeaderEvent: "alert.firing",
	}, body)
}

func (r *rig) knob(name, body string) sent {
	r.t.Helper()
	return r.post(PathControl+name, map[string]string{"Content-Type": "application/json"}, []byte(body))
}

func (r *rig) state(query string) (State, string) {
	r.t.Helper()
	response, err := r.client.Get(r.server.URL + PathControl + "state" + query)
	if err != nil {
		r.t.Fatalf("state could not be read: %v", err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	var out State
	if response.StatusCode != http.StatusOK || json.Unmarshal(raw, &out) != nil {
		r.t.Fatalf("state should be a JSON document, got %d %s", response.StatusCode, raw)
	}
	return out, string(raw)
}

func (r *rig) last() Record {
	r.t.Helper()
	state, _ := r.state("?last=1")
	if len(state.Deliveries) != 1 {
		r.t.Fatalf("one recorded delivery was expected, got %d", len(state.Deliveries))
	}
	return state.Deliveries[0]
}

var sample = []byte(`{"version":1,"event":"firing","sequence":1,"alert":{"id":"alt_one","kind":"agent_silent"}}`)

func TestSignedDeliveryIsAcceptedAndRecorded(t *testing.T) {
	r := start(t)
	if got := Signature(r.value, "1803895200", sample); got != reference(r.value, 1803895200, sample) {
		t.Fatalf("exported signature differs from the documented scheme: %q", got)
	}
	answer := r.deliver("dlv_one", sample)
	if answer.err != nil || answer.status != http.StatusOK || !strings.Contains(answer.body, `"accepted"`) {
		t.Fatalf("a correctly signed delivery should be accepted, got %d %q %v", answer.status, answer.body, answer.err)
	}
	record := r.last()
	if !record.Signed || !record.Verified || record.Reason != ReasonNone || record.Outcome != OutcomeAccepted || record.Status != http.StatusOK {
		t.Fatalf("record should show a verified delivery: %+v", record)
	}
	if record.IdempotencyKey != "dlv_one" || record.Event != "alert.firing" || record.Method != http.MethodPost || record.Path != PathHook || record.Body != string(sample) || record.Bytes != len(sample) {
		t.Fatalf("record should keep the delivery as it arrived: %+v", record)
	}
	if record.ContentType != "application/json" || record.Seq != 1 || record.ReceivedAt != "2027-03-01T10:00:00Z" {
		t.Fatalf("record should keep the content type, the order and the arrival time: %+v", record)
	}
	state, _ := r.state("")
	if state.Received != 1 || state.Accepted != 1 || state.Rejected != 0 || !state.SecretSet || state.Recorded != 1 {
		t.Fatalf("counters should show one accepted delivery: %+v", state)
	}
	if nested := r.post(PathHook+"/team/one", map[string]string{HeaderTimestamp: strconv.FormatInt(r.clock.Now().Unix(), 10), HeaderSignature: reference(r.value, r.clock.Now().Unix(), sample), HeaderIdempotency: "dlv_two"}, sample); nested.status != http.StatusOK {
		t.Fatalf("a path below the hook path should be received as well, got %d", nested.status)
	}
}

func TestDeliveriesThatDoNotVerifyAreRejected(t *testing.T) {
	r := start(t)
	stamp := r.clock.Now().Unix()
	good := reference(r.value, stamp, sample)
	cases := []struct {
		name   string
		header map[string]string
		body   []byte
		reason string
	}{
		{"another signing value", map[string]string{HeaderTimestamp: strconv.FormatInt(stamp, 10), HeaderSignature: reference(material("b"), stamp, sample)}, sample, ReasonMismatch},
		{"changed body", map[string]string{HeaderTimestamp: strconv.FormatInt(stamp, 10), HeaderSignature: good}, append([]byte(" "), sample...), ReasonMismatch},
		{"changed timestamp", map[string]string{HeaderTimestamp: strconv.FormatInt(stamp+1, 10), HeaderSignature: good}, sample, ReasonMismatch},
		{"no signature", map[string]string{HeaderTimestamp: strconv.FormatInt(stamp, 10)}, sample, ReasonMissing},
		{"no timestamp", map[string]string{HeaderSignature: good}, sample, ReasonMissing},
		{"timestamp that is not a number", map[string]string{HeaderTimestamp: "soon", HeaderSignature: good}, sample, ReasonMalformed},
		{"signature without the scheme", map[string]string{HeaderTimestamp: strconv.FormatInt(stamp, 10), HeaderSignature: strings.TrimPrefix(good, SignatureScheme+"=")}, sample, ReasonMalformed},
		{"old timestamp", map[string]string{HeaderTimestamp: strconv.FormatInt(stamp-3600, 10), HeaderSignature: reference(r.value, stamp-3600, sample)}, sample, ReasonStale},
		{"timestamp from the future", map[string]string{HeaderTimestamp: strconv.FormatInt(stamp+3600, 10), HeaderSignature: reference(r.value, stamp+3600, sample)}, sample, ReasonStale},
	}
	for index, tc := range cases {
		answer := r.post(PathHook, tc.header, tc.body)
		if answer.status != http.StatusUnauthorized || !strings.Contains(answer.body, "SIGNATURE_REJECTED") {
			t.Fatalf("%s: delivery should be answered with 401, got %d %q", tc.name, answer.status, answer.body)
		}
		record := r.last()
		if record.Verified || record.Outcome != OutcomeRejected || record.Reason != tc.reason {
			t.Fatalf("%s: record should name the reason %q: %+v", tc.name, tc.reason, record)
		}
		if state, _ := r.state(""); state.Rejected != index+1 || state.Accepted != 0 {
			t.Fatalf("%s: counters should show %d rejected deliveries: %+v", tc.name, index+1, state)
		}
	}
	open := build(t, Options{}, true)
	open.value = material("c")
	if answer := open.deliver("dlv_one", sample); answer.status != http.StatusUnauthorized {
		t.Fatalf("without a signing value nothing can be accepted, got %d", answer.status)
	}
	if record := open.last(); record.Reason != ReasonNoSecret {
		t.Fatalf("record should say that no signing value is set: %+v", record)
	}
	if answer := open.knob("secret", `{"secret":"`+open.value+`"}`); answer.status != http.StatusOK {
		t.Fatalf("signing value should be settable on the control surface, got %d %q", answer.status, answer.body)
	}
	if answer := open.deliver("dlv_two", sample); answer.status != http.StatusOK {
		t.Fatalf("after the signing value was set the delivery should be accepted, got %d", answer.status)
	}
}

func TestRepeatedKeysAreFlaggedAsDuplicates(t *testing.T) {
	r := start(t)
	r.deliver("dlv_same", sample)
	r.deliver("dlv_same", sample)
	r.deliver("dlv_other", sample)
	state, _ := r.state("")
	if state.Accepted != 3 || state.Duplicates != 1 || len(state.Deliveries) != 3 {
		t.Fatalf("one of three deliveries repeats a key: %+v", state)
	}
	if state.Deliveries[0].Duplicate || !state.Deliveries[1].Duplicate || state.Deliveries[2].Duplicate {
		t.Fatalf("only the second delivery is a repetition: %+v", state.Deliveries)
	}
}

func TestFailKnobAnswersWithTheStatusForTheCount(t *testing.T) {
	r := start(t)
	if answer := r.knob("fail", `{"status":503,"count":2}`); answer.status != http.StatusOK {
		t.Fatalf("fail knob should be accepted, got %d %q", answer.status, answer.body)
	}
	if state, _ := r.state(""); state.Pending.Fail != 2 {
		t.Fatalf("two failures should be pending: %+v", state.Pending)
	}
	for round := 1; round <= 2; round++ {
		if answer := r.deliver("dlv_one", sample); answer.status != http.StatusServiceUnavailable {
			t.Fatalf("delivery %d should be answered with 503, got %d", round, answer.status)
		}
	}
	if answer := r.deliver("dlv_one", sample); answer.status != http.StatusOK {
		t.Fatalf("the third delivery should be accepted again, got %d", answer.status)
	}
	state, _ := r.state("")
	if state.Failed != 2 || state.Accepted != 1 || state.Duplicates != 0 || state.Deliveries[0].Outcome != OutcomeFailed || state.Deliveries[0].Status != http.StatusServiceUnavailable {
		t.Fatalf("two failed and one accepted delivery were expected, a failed attempt is not a duplicate: %+v", state)
	}
}

func TestDelayKnobHoldsTheAnswer(t *testing.T) {
	r := start(t)
	if answer := r.knob("delay", `{"milliseconds":300,"count":1}`); answer.status != http.StatusOK {
		t.Fatalf("delay knob should be accepted, got %d", answer.status)
	}
	began := time.Now()
	answer := r.deliver("dlv_one", sample)
	if waited := time.Since(began); answer.status != http.StatusOK || waited < 300*time.Millisecond {
		t.Fatalf("delivery should be accepted after at least 300ms, got %d after %s", answer.status, waited)
	}
	began = time.Now()
	r.deliver("dlv_two", sample)
	if waited := time.Since(began); waited > 250*time.Millisecond {
		t.Fatalf("delay applied to one delivery only, the next one took %s", waited)
	}
}

func TestDropKnobClosesTheConnectionWithoutAnAnswer(t *testing.T) {
	for _, hook := range []bool{true, false} {
		r := build(t, Options{Secret: material("a")}, hook)
		if answer := r.knob("drop", `{"count":1}`); answer.status != http.StatusOK {
			t.Fatalf("drop knob should be accepted, got %d", answer.status)
		}
		if answer := r.deliver("dlv_one", sample); answer.err == nil {
			t.Fatalf("connection hook %v: a dropped delivery must not receive an answer, got %d", hook, answer.status)
		}
		if answer := r.deliver("dlv_one", sample); answer.status != http.StatusOK {
			t.Fatalf("connection hook %v: the next delivery should be accepted, got %d %v", hook, answer.status, answer.err)
		}
		state, _ := r.state("")
		if state.Dropped != 1 || state.Accepted != 1 || state.Deliveries[0].Outcome != OutcomeDropped || state.Deliveries[0].Status != 0 {
			t.Fatalf("connection hook %v: one dropped and one accepted delivery were expected: %+v", hook, state)
		}
	}
}

func TestRedirectKnobPointsToAnotherAddress(t *testing.T) {
	r := start(t)
	if answer := r.knob("redirect", `{"location":"https://10.0.0.7:8443/hook","count":1}`); answer.status != http.StatusOK {
		t.Fatalf("redirect knob should be accepted, got %d %q", answer.status, answer.body)
	}
	answer := r.deliver("dlv_one", sample)
	if answer.status != http.StatusTemporaryRedirect || answer.header.Get("Location") != "https://10.0.0.7:8443/hook" {
		t.Fatalf("delivery should be redirected with 307, got %d to %q", answer.status, answer.header.Get("Location"))
	}
	if answer := r.knob("redirect", `{"location":"https://other.example.test/hook","status":302}`); answer.status != http.StatusOK {
		t.Fatalf("redirect knob with a status should be accepted, got %d", answer.status)
	}
	if answer := r.deliver("dlv_two", sample); answer.status != http.StatusFound {
		t.Fatalf("redirect should use the requested status, got %d", answer.status)
	}
	state, _ := r.state("")
	if state.Redirected != 2 || state.Accepted != 0 || state.Deliveries[0].Outcome != OutcomeRedirected {
		t.Fatalf("two redirected deliveries were expected: %+v", state)
	}
}

func TestRecordsAreBounded(t *testing.T) {
	r := build(t, Options{Secret: material("a"), Capacity: 3}, true)
	for round := 1; round <= 5; round++ {
		r.deliver("dlv_"+strconv.Itoa(round), sample)
	}
	state, _ := r.state("")
	if state.Received != 5 || state.Recorded != 3 || state.Discarded != 2 || len(state.Deliveries) != 3 || state.Deliveries[0].Seq != 3 {
		t.Fatalf("only the three newest deliveries should be kept: %+v", state)
	}
	if limited, _ := r.state("?last=2"); len(limited.Deliveries) != 2 || limited.Deliveries[1].Seq != 5 {
		t.Fatalf("the last two deliveries should be returned on request: %+v", limited.Deliveries)
	}
	large := append([]byte(`{"pad":"`), bytes.Repeat([]byte("p"), MaxRecordedBody)...)
	large = append(large, []byte(`"}`)...)
	r.deliver("dlv_large", large)
	if record := r.last(); !record.Truncated || len(record.Body) != MaxRecordedBody || record.Bytes != len(large) || !record.Verified {
		t.Fatalf("a long body should be verified whole and stored shortened: truncated %v stored %d bytes %d", record.Truncated, len(record.Body), record.Bytes)
	}
	if _, err := New(Options{Capacity: MaxCapacity + 1}); err == nil {
		t.Fatal("a capacity above the bound must be refused")
	}
}

func TestOversizedBodyIsRefused(t *testing.T) {
	r := start(t)
	answer := r.deliver("dlv_one", bytes.Repeat([]byte("x"), MaxBodyBytes+1))
	if answer.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("a body above the bound should be answered with 413, got %d", answer.status)
	}
	if record := r.last(); record.Outcome != OutcomeTooLarge || record.Body != "" {
		t.Fatalf("an oversized body must not be stored: %+v", record.Outcome)
	}
}

func TestControlSurfaceValidatesItsInput(t *testing.T) {
	r := start(t)
	refused := []struct {
		knob string
		body string
		code int
	}{
		{"fail", `{"status":200}`, http.StatusBadRequest},
		{"fail", `{"status":600}`, http.StatusBadRequest},
		{"fail", `{"status":503,"count":-1}`, http.StatusBadRequest},
		{"fail", `{"status":503,"count":1001}`, http.StatusBadRequest},
		{"fail", `{"status":503,"extra":1}`, http.StatusBadRequest},
		{"fail", `{"status":503} trailing`, http.StatusBadRequest},
		{"delay", `{"milliseconds":0}`, http.StatusBadRequest},
		{"delay", `{"milliseconds":30001}`, http.StatusBadRequest},
		{"redirect", `{"location":"/relative"}`, http.StatusBadRequest},
		{"redirect", `{"location":"https://other.example.test/","status":200}`, http.StatusBadRequest},
		{"redirect", `{}`, http.StatusBadRequest},
		{"secret", `{"secret":"short"}`, http.StatusBadRequest},
		{"secret", `{"secret":"with a space inside the value"}`, http.StatusBadRequest},
		{"replay", `{}`, http.StatusNotImplemented},
	}
	for _, tc := range refused {
		if answer := r.knob(tc.knob, tc.body); answer.status != tc.code {
			t.Fatalf("knob %s with %s should be answered with %d, got %d %q", tc.knob, tc.body, tc.code, answer.status, answer.body)
		}
	}
	if state, _ := r.state(""); state.Pending != (Pending{}) {
		t.Fatalf("a refused knob must not change anything: %+v", state.Pending)
	}
	if answer := r.post(PathControl+"fail?status=502&count=1", nil, nil); answer.status != http.StatusOK {
		t.Fatalf("a knob should accept its values as query parameters, got %d %q", answer.status, answer.body)
	}
	if answer := r.deliver("dlv_one", sample); answer.status != http.StatusBadGateway {
		t.Fatalf("the knob set through the query should apply, got %d", answer.status)
	}
	response, err := r.client.Get(r.server.URL + PathControl + "state?last=many")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("a state request with an invalid bound should be refused, got %d", response.StatusCode)
	}
}

func TestSigningValueNeverAppearsInStateOrAnswers(t *testing.T) {
	r := start(t)
	r.deliver("dlv_one", sample)
	r.post(PathHook, map[string]string{HeaderTimestamp: "1", HeaderSignature: "v1=" + r.value}, sample)
	next := material("z")
	answer := r.knob("secret", `{"secret":"`+next+`"}`)
	_, raw := r.state("")
	for _, value := range []string{r.value, next} {
		if strings.Contains(raw, value) || strings.Contains(answer.body, value) {
			t.Fatal("the signing value must appear neither in the state nor in an answer")
		}
	}
	if _, err := New(Options{Secret: "short"}); err == nil {
		t.Fatal("a signing value that is too short must be refused at start")
	}
}

func TestResetClearsRecordsAndKnobsButKeepsTheSigningValue(t *testing.T) {
	r := start(t)
	r.deliver("dlv_one", sample)
	r.knob("fail", `{"status":500,"count":5}`)
	r.knob("delay", `{"milliseconds":5000,"count":5}`)
	if answer := r.knob("reset", ""); answer.status != http.StatusOK {
		t.Fatalf("reset should be accepted, got %d", answer.status)
	}
	state, _ := r.state("")
	if state.Received != 0 || state.Recorded != 0 || state.Pending != (Pending{}) || !state.SecretSet || len(state.Deliveries) != 0 {
		t.Fatalf("reset should clear records and knobs: %+v", state)
	}
	if answer := r.deliver("dlv_one", sample); answer.status != http.StatusOK {
		t.Fatalf("after the reset a signed delivery should still be accepted, got %d", answer.status)
	}
	if record := r.last(); record.Duplicate || record.Seq != 1 {
		t.Fatalf("reset should forget the keys seen before: %+v", record)
	}
}

func TestOtherMethodsAndPathsAreRefused(t *testing.T) {
	r := start(t)
	response, err := r.client.Get(r.server.URL + PathHook)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("only POST is received on the hook path, got %d", response.StatusCode)
	}
	if record := r.last(); record.Outcome != OutcomeRefused || record.Method != http.MethodGet {
		t.Fatalf("a refused method should be recorded: %+v", record)
	}
	if answer := r.post("/elsewhere", nil, sample); answer.status != http.StatusNotFound {
		t.Fatalf("an unknown path should be answered with 404, got %d", answer.status)
	}
	if answer := r.post(PathControl+"state", nil, nil); answer.status != http.StatusNotImplemented {
		t.Fatalf("state is read with GET only, got %d", answer.status)
	}
	health, err := r.client.Get(r.server.URL + PathHealth)
	if err != nil {
		t.Fatal(err)
	}
	health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Fatalf("health path should answer 200, got %d", health.StatusCode)
	}
	if state, _ := r.state(""); state.Received != 1 {
		t.Fatalf("only requests to the hook path are counted: %+v", state)
	}
}

func TestDirectKnobsMatchTheControlSurface(t *testing.T) {
	r := start(t)
	if err := r.sim.Fail(404, 1); err != nil {
		t.Fatalf("direct fail knob should be accepted: %v", err)
	}
	if err := r.sim.Delay(50, 1); err != nil {
		t.Fatalf("direct delay knob should be accepted: %v", err)
	}
	if err := r.sim.Fail(99, 1); err == nil {
		t.Fatal("direct fail knob should validate the status")
	}
	if err := r.sim.Redirect("ftp://other.example.test/", 0, 1); err == nil {
		t.Fatal("direct redirect knob should validate the location")
	}
	if err := r.sim.Drop(MaxKnobCount + 1); err == nil {
		t.Fatal("direct drop knob should validate the count")
	}
	if state := r.sim.State(-1); state.Pending.Fail != 1 || state.Pending.Delay != 1 || state.Pending.DelayMS != 50 {
		t.Fatalf("direct knobs should be visible in the state: %+v", state.Pending)
	}
	if answer := r.deliver("dlv_one", sample); answer.status != http.StatusNotFound {
		t.Fatalf("the direct fail knob should apply, got %d", answer.status)
	}
	next := material("n")
	if err := r.sim.SetSecret(next); err != nil {
		t.Fatalf("direct signing value should be accepted: %v", err)
	}
	r.value = next
	if answer := r.deliver("dlv_two", sample); answer.status != http.StatusOK {
		t.Fatalf("a delivery signed with the new value should be accepted, got %d", answer.status)
	}
	r.sim.Reset()
	if state := r.sim.State(-1); state.Received != 0 {
		t.Fatalf("direct reset should clear the records: %+v", state)
	}
}

func TestConcurrentDeliveriesAreCountedExactly(t *testing.T) {
	r := start(t)
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for round := 0; round < 10; round++ {
				r.deliver("dlv_"+strconv.Itoa(worker)+"_"+strconv.Itoa(round), sample)
			}
		}(worker)
	}
	group.Wait()
	state, _ := r.state("")
	if state.Received != 80 || state.Accepted != 80 || state.Duplicates != 0 || state.Recorded != 80 {
		t.Fatalf("eighty distinct deliveries should be accepted once each: received %d accepted %d duplicates %d", state.Received, state.Accepted, state.Duplicates)
	}
}
