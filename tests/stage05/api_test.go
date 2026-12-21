package stage05

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/decisionapi"
	"wafcore/internal/decisionapi/storetest"
	"wafcore/internal/engine"
	"wafcore/internal/ids"
	"wafcore/tests/contract"
	"wafcore/tests/kit"
)

const decider, manager = "decider", "manager"

func check(id, method, path string, query [][2]string, extra string) []byte {
	pairs := []map[string]string{}
	for _, item := range query {
		pairs = append(pairs, map[string]string{"name": item[0], "value": item[1]})
	}
	encoded, _ := json.Marshal(pairs)
	if extra == "" {
		extra = `"coverage":"no_body"`
	}
	return []byte(`{"request_id":"` + id + `","host":"shop.example.com","method":"` + method + `","path":"` + path + `","query":` + string(encoded) + `,"client":{"source":"trusted_proxy","address":"192.0.2.25"},` + extra + `}`)
}

func decide(t *testing.T, base string, body []byte) engine.Decision {
	t.Helper()
	reply := kit.API(t, decider, base, http.MethodPost, "/v1/decide", body)
	if reply.Status != http.StatusOK {
		t.Fatalf("could not get a decision: %d %s", reply.Status, reply.Body)
	}
	contract.Load(t).Validate(t, "Decision", reply.Body)
	var d engine.Decision
	kit.JSON(t, reply, &d)
	return d
}

func problem(t *testing.T, reply kit.Reply, status int, code string) {
	t.Helper()
	if reply.Status != status {
		t.Fatalf("status %d, want %d: %s", reply.Status, status, reply.Body)
	}
	contract.Load(t).Validate(t, "Problem", reply.Body)
	var body struct {
		Code      string `json:"code"`
		Retryable bool   `json:"retryable"`
	}
	kit.JSON(t, reply, &body)
	if body.Code != code {
		t.Fatalf("error code %q, want %q", body.Code, code)
	}
	if reply.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("error response is cacheable: %q", reply.Header.Get("Cache-Control"))
	}
}

func seed(t *testing.T, agent int, ttl int) decisionapi.Action {
	t.Helper()
	reply := kit.Admin(t, agent, http.MethodPost, "/internal/v1/actions", []byte(`{"route_id":"search-v1","reason_code":"MANUAL","ttl_seconds":`+strconv.Itoa(ttl)+`}`))
	if reply.Status != http.StatusCreated {
		t.Fatalf("could not create the action: %d %s", reply.Status, reply.Body)
	}
	var action decisionapi.Action
	kit.JSON(t, reply, &action)
	return action
}

func queued(t *testing.T, requestID string) []decisionapi.QueuedOutcome {
	t.Helper()
	reply := kit.Admin(t, 0, http.MethodGet, "/internal/v1/outcomes?limit=500", nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("could not read the outcome queue: %d %s", reply.Status, reply.Body)
	}
	var page struct {
		Items []decisionapi.QueuedOutcome `json:"items"`
	}
	kit.JSON(t, reply, &page)
	found := []decisionapi.QueuedOutcome{}
	for _, item := range page.Items {
		if item.RequestID == requestID {
			found = append(found, item)
		}
	}
	return found
}

func report(event string, d engine.Decision, applied string, status int) []byte {
	body := `{"event_id":"` + event + `","decision_id":"` + d.DecisionID + `","request_id":"` + d.RequestID + `","applied":"` + applied + `","observed_at":"` + time.Now().UTC().Format(time.RFC3339) + `"`
	if status != 0 {
		body += `,"http_status":` + strconv.Itoa(status)
	}
	return []byte(body + `}`)
}

func TestContractExamplesOnLiveService(t *testing.T) {
	doc := contract.Load(t)
	base := kit.APIURLs(t)[0]
	op := doc.Operation(t, "decide")
	decisions := map[string]engine.Decision{}
	for _, name := range []string{"product", "pageRange"} {
		reply := kit.API(t, decider, base, op.Method, op.Path, op.Examples["request"][name])
		if reply.Status != http.StatusOK {
			t.Fatalf("example %s: %d %s", name, reply.Status, reply.Body)
		}
		doc.Validate(t, op.Responses["200"], reply.Body)
		var got, want map[string]any
		kit.JSON(t, reply, &got)
		json.Unmarshal(op.Examples["200"][name], &want)
		for _, field := range []string{"request_id", "route_id", "mode", "action", "would_action", "origin", "severity", "reason_code", "field", "rule_id", "client_status"} {
			if !reflect.DeepEqual(got[field], want[field]) {
				t.Fatalf("example %s: field %s is %v, contract says %v", name, field, got[field], want[field])
			}
		}
		var d engine.Decision
		kit.JSON(t, reply, &d)
		decisions[name] = d
	}

	op = doc.Operation(t, "checkResponse")
	var request map[string]any
	json.Unmarshal(op.Examples["request"]["list"], &request)
	request["request_id"], request["parent_decision_id"] = decisions["product"].RequestID, decisions["product"].DecisionID
	body, _ := json.Marshal(request)
	doc.Validate(t, op.Request, body)
	reply := kit.API(t, decider, base, op.Method, op.Path, body)
	if reply.Status != http.StatusOK {
		t.Fatalf("response check example: %d %s", reply.Status, reply.Body)
	}
	doc.Validate(t, op.Responses["200"], reply.Body)
	var checked, expected map[string]any
	kit.JSON(t, reply, &checked)
	json.Unmarshal(op.Examples["200"]["list"], &expected)
	for _, field := range []string{"mode", "action", "would_action", "reason_code"} {
		if checked[field] != expected[field] {
			t.Fatalf("response check: field %s is %v, contract says %v", field, checked[field], expected[field])
		}
	}

	op = doc.Operation(t, "recordOutcome")
	outcome := report(ids.New("evt_"), decisions["pageRange"], "block", 400)
	doc.Validate(t, op.Request, outcome)
	reply = kit.API(t, decider, base, op.Method, op.Path, outcome)
	if reply.Status != http.StatusAccepted {
		t.Fatalf("outcome example: %d %s", reply.Status, reply.Body)
	}
	doc.Validate(t, op.Responses["202"], reply.Body)

	action := seed(t, 0, 600)
	op = doc.Operation(t, "getAction")
	reply = kit.API(t, manager, base, op.Method, strings.Replace(op.Path, "{id}", action.ActionID, 1), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("action state: %d %s", reply.Status, reply.Body)
	}
	doc.Validate(t, op.Responses["200"], reply.Body)

	op = doc.Operation(t, "revokeAction")
	var revoke map[string]any
	json.Unmarshal(op.Examples["request"]["revoke"], &revoke)
	revoke["operation_id"] = ids.New("op_")
	body, _ = json.Marshal(revoke)
	doc.Validate(t, op.Request, body)
	reply = kit.API(t, manager, base, op.Method, strings.Replace(op.Path, "{id}", action.ActionID, 1), body)
	if reply.Status != http.StatusAccepted {
		t.Fatalf("revoke example: %d %s", reply.Status, reply.Body)
	}
	doc.Validate(t, op.Responses["202"], reply.Body)
}

func TestEveryOperationRequiresIdentityAndTheRightPermission(t *testing.T) {
	doc := contract.Load(t)
	action := seed(t, 0, 600)
	valid := map[string][]byte{
		"decide":        check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "pen"}}, ""),
		"checkResponse": []byte(`{"request_id":"req_000000000001","parent_decision_id":"dec_000000000001","status":200,"media_type":"application/json","body":{}}`),
		"recordOutcome": []byte(`{"event_id":"evt_000000000001","decision_id":"dec_000000000001","request_id":"req_000000000001","applied":"allow","http_status":200,"observed_at":"2026-12-18T09:00:00Z"}`),
		"revokeAction":  []byte(`{"operation_id":"` + ids.New("op_") + `","reason":"Permission test"}`),
	}
	for index, base := range kit.APIURLs(t) {
		for _, op := range doc.Operations {
			t.Run(fmt.Sprintf("agent%d/%s", index+1, op.ID), func(t *testing.T) {
				path := strings.Replace(op.Path, "{id}", action.ActionID, 1)
				owner, other := decider, manager
				if op.ID == "getAction" || op.ID == "revokeAction" {
					owner, other = manager, decider
				}
				problem(t, kit.API(t, "", base, op.Method, path, valid[op.ID]), 401, "SERVICE_IDENTITY_REQUIRED")
				problem(t, kit.API(t, "stranger", base, op.Method, path, valid[op.ID]), 403, "PERMISSION_DENIED")
				problem(t, kit.API(t, other, base, op.Method, path, valid[op.ID]), 403, "PERMISSION_DENIED")
				if reply := kit.API(t, owner, base, op.Method, path, valid[op.ID]); reply.Status == 401 || reply.Status == 403 || reply.Status >= 500 {
					t.Fatalf("authorised identity was not served: %d %s", reply.Status, reply.Body)
				}
			})
		}
	}
	base := kit.APIURLs(t)[0]
	got := kit.API(t, manager, base, http.MethodGet, "/v1/actions/"+action.ActionID, nil)
	var after decisionapi.Action
	kit.JSON(t, got, &after)
	if after.State == decisionapi.StatePending {
		t.Fatalf("authorised revoke was not applied: %s", got.Body)
	}
	untouched := seed(t, 0, 600)
	for _, role := range []string{"", "stranger", decider} {
		kit.API(t, role, base, http.MethodPost, "/v1/actions/"+untouched.ActionID+"/revoke", []byte(`{"operation_id":"`+ids.New("op_")+`","reason":"Unauthorised attempt"}`))
	}
	kit.JSON(t, kit.API(t, manager, base, http.MethodGet, "/v1/actions/"+untouched.ActionID, nil), &after)
	if after.State != decisionapi.StatePending {
		t.Fatalf("unauthorised call changed the action state: %s", after.State)
	}
}

func TestRequestsOutsideTheContractGetProblemsAndNoDecision(t *testing.T) {
	base := kit.APIURLs(t)[0]
	id := ids.New("req_")
	valid := string(check(id, "GET", "/search", [][2]string{{"q", "pen"}}, ""))
	cases := map[string]struct {
		body   string
		status int
		code   string
	}{
		"malformed JSON":             {`{"request_id":`, 400, "JSON_INVALID"},
		"undefined field":            {strings.Replace(valid, `"coverage"`, `"headers":{},"coverage"`, 1), 400, "REQUEST_INVALID"},
		"duplicate key":              {strings.Replace(valid, `"coverage"`, `"method":"POST","coverage"`, 1), 400, "JSON_INVALID"},
		"invalid method":             {strings.Replace(valid, `"GET"`, `"TRACE"`, 1), 400, "METHOD_INVALID"},
		"path with query":            {strings.Replace(valid, `"/search"`, `"/search?q=1"`, 1), 400, "PATH_INVALID"},
		"raw session identifier":     {strings.Replace(valid, `"address":"192.0.2.25"`, `"address":"192.0.2.25","session_ref":"PHPSESSID-123"`, 1), 400, "CLIENT_INVALID"},
		"complete coverage, no body": {strings.Replace(valid, `"no_body"`, `"complete_json"`, 1), 400, "BODY_INVALID"},
		"unknown site":               {strings.Replace(valid, "shop.example.com", "other.example.net", 1), 404, "SITE_UNKNOWN"},
		"body over the limit":        {strings.Replace(valid, `"coverage":"no_body"`, `"coverage":"complete_json","body":{"note":"`+strings.Repeat("a", 64<<10)+`"}`, 1), 413, "BODY_TOO_LARGE"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if c.status == 400 && name != "duplicate key" {
				if err := contract.Load(t).Check("CheckRequest", []byte(c.body)); err == nil {
					t.Fatalf("sample is valid under the contract, test is meaningless: %s", c.body)
				}
			}
			problem(t, kit.API(t, decider, base, http.MethodPost, "/v1/decide", []byte(c.body)), c.status, c.code)
		})
	}
	if reply := kit.Admin(t, 0, http.MethodGet, "/internal/v1/api/decisions/"+id, nil); reply.Status != http.StatusNotFound {
		t.Fatalf("invalid requests produced a decision record: %d %s", reply.Status, reply.Body)
	}
	for _, path := range []string{"/v1/unknown", "/v1/actions/a/b/c", "/v2/decide"} {
		problem(t, kit.API(t, decider, base, http.MethodGet, path, nil), 404, "NOT_FOUND")
	}
	problem(t, kit.API(t, manager, base, http.MethodGet, "/v1/actions/short", nil), 400, "ACTION_ID_INVALID")
	problem(t, kit.API(t, manager, base, http.MethodGet, "/v1/actions/act_unknown_000001", nil), 404, "ACTION_UNKNOWN")
}

func TestReplayIsSharedAcrossAgentsAndBoundToContent(t *testing.T) {
	bases := kit.APIURLs(t)
	if len(bases) != 2 {
		t.Fatalf("expected two decision endpoints: %v", bases)
	}
	id := ids.New("req_")
	body := check(id, "GET", "/search", [][2]string{{"q", "pen"}, {"page", "0"}}, "")
	first := kit.API(t, decider, bases[0], http.MethodPost, "/v1/decide", body)
	if first.Status != http.StatusOK {
		t.Fatalf("first decision: %d %s", first.Status, first.Body)
	}
	for round := range 3 {
		for _, base := range bases {
			again := kit.API(t, decider, base, http.MethodPost, "/v1/decide", body)
			if again.Status != http.StatusOK || !bytes.Equal(first.Body, again.Body) {
				t.Fatalf("round %d: %s answered differently:\n%s\n%s", round, base, first.Body, again.Body)
			}
		}
	}
	changed := check(id, "GET", "/search", [][2]string{{"q", "pen"}, {"page", "1"}}, "")
	for _, base := range bases {
		problem(t, kit.API(t, decider, base, http.MethodPost, "/v1/decide", changed), 409, "REQUEST_ID_CONFLICT")
	}
	ttl, err := kit.Redis(t).PTTL(context.Background(), "waf:{demo/test}:req:"+id).Result()
	kit.Infra(t, err, "state store")
	if ttl <= 100*time.Second || ttl > 120*time.Second {
		t.Fatalf("replay record has %s left, want 100-120 s", ttl)
	}
	var d engine.Decision
	kit.JSON(t, first, &d)
	record, err := kit.Redis(t).PTTL(context.Background(), "waf:{demo/test}:dec:"+d.DecisionID).Result()
	kit.Infra(t, err, "state store")
	if record <= 10*time.Minute || record > 15*time.Minute {
		t.Fatalf("decision record has %s left", record)
	}
}

func TestConcurrentIdenticalRequestsGetOneDecision(t *testing.T) {
	bases := kit.APIURLs(t)
	body := check(ids.New("req_"), "POST", "/orders", nil, `"coverage":"complete_json","body":{"sku":"ABC-1234","quantity":2}`)
	const workers = 32
	replies := make([]kit.Reply, workers)
	var group sync.WaitGroup
	for i := range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			replies[i] = kit.API(t, decider, bases[i%len(bases)], http.MethodPost, "/v1/decide", body)
		}()
	}
	group.Wait()
	for i, reply := range replies {
		if reply.Status != http.StatusOK || !bytes.Equal(reply.Body, replies[0].Body) {
			t.Fatalf("reply %d differs: %d %s\n%s", i, reply.Status, reply.Body, replies[0].Body)
		}
	}
}

func adapter(t *testing.T, method, target string, body []byte, headers map[string]string) kit.Reply {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := kit.Request(t, method, kit.Env(t, "ADAPTER_URL")+target, reader)
	req.Host = kit.Env(t, "GATEWAY_HOST")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return kit.Do(t, kit.Client(kit.TLS(t, req.Host, false)), req)
}

func inline(t *testing.T, method, target string, body []byte, headers map[string]string) kit.Reply {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req := kit.GatewayRequest(t, method, target, reader)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return kit.Do(t, kit.Gateway(t), req)
}

func remote(t *testing.T, requestID string) engine.Decision {
	t.Helper()
	reply := kit.Admin(t, 0, http.MethodGet, "/internal/v1/api/decisions/"+requestID, nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("HTTP decision not found (%s): %d %s", requestID, reply.Status, reply.Body)
	}
	var d engine.Decision
	kit.JSON(t, reply, &d)
	return d
}

var jsonType = map[string]string{"Content-Type": "application/json"}

func TestBlockInsideHTTP200IsNeverForwarded(t *testing.T) {
	kit.ResetShopCounter(t)
	cases := []struct {
		method string
		target string
		body   string
		status int
		code   string
		field  string
	}{
		{"GET", "/search?q=pen&page=0", "", 400, "PAGE_RANGE", "query.page"},
		{"GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "", 403, "", ""},
		{"GET", "/management", "", 403, "", ""},
		{"POST", "/orders", `{"sku":"ABC-1234","quantity":0}`, 400, "QUANTITY_RANGE", "body.quantity"},
		{"POST", "/orders", `{"sku":"ABC-1234","quantity":1,"note":"1' OR '1'='1' -- "}`, 403, "", ""},
		{"POST", "/orders", `{"sku":"ABC-1234","quantity":1,"note":"` + strings.Repeat("a", 5000) + `"}`, 413, "BODY_TOO_LARGE", "body"},
	}
	for _, c := range cases {
		var body []byte
		headers := map[string]string{}
		if c.body != "" {
			body, headers = []byte(c.body), jsonType
		}
		reply := adapter(t, c.method, c.target, body, headers)
		if reply.Status != c.status {
			t.Fatalf("%s %s status %d, want %d: %s", c.method, c.target, reply.Status, c.status, reply.Body)
		}
		var shown map[string]string
		kit.JSON(t, reply, &shown)
		id := reply.Header.Get("X-Request-Id")
		if shown["code"] != c.code || shown["field"] != c.field || shown["request_id"] != id || id == "" {
			t.Fatalf("%s %s unexpected error body: %s", c.method, c.target, reply.Body)
		}
		d := remote(t, id)
		if d.Action != "block" || d.ClientStatus != c.status || d.RuleID == "" {
			t.Fatalf("%s %s: decision inside HTTP 200 is not a block: %+v", c.method, c.target, d)
		}
		for _, secret := range []string{d.RuleID, "crs-", "SECURITY_"} {
			if c.status == 403 && strings.Contains(string(reply.Body), secret) {
				t.Fatalf("security rejection leaks details: %s", reply.Body)
			}
		}
	}
	if got := kit.ShopCounter(t).Total; got != 0 {
		t.Fatalf("rejected requests reached the origin: %d", got)
	}
	ok := adapter(t, "POST", "/orders", []byte(`{"sku":"ABC-1234","quantity":2}`), jsonType)
	if ok.Status != http.StatusCreated {
		t.Fatalf("conforming order: %d %s", ok.Status, ok.Body)
	}
	if got := kit.ShopCounter(t).Routes["POST /orders"]; got != 1 {
		t.Fatalf("conforming order reached the origin %d times", got)
	}
}

func TestObserveModeNeverEnforces(t *testing.T) {
	bad := []byte(`{"rating":9,"comment":"<script>alert(1)</script>"}`)
	d := decide(t, kit.APIURLs(t)[0], check(ids.New("req_"), "POST", "/feedback", nil, `"coverage":"complete_json","body":`+string(bad)))
	if d.Mode != "observe" || d.Action != "allow" || d.WouldAction != "block" || d.ClientStatus != 0 || d.RuleID == "" {
		t.Fatalf("observe decision: %+v", d)
	}
	kit.ResetShopCounter(t)
	through := adapter(t, "POST", "/feedback", bad, jsonType)
	if through.Status != http.StatusAccepted {
		t.Fatalf("adapter blocked on an observe route: %d %s", through.Status, through.Body)
	}
	if seen := remote(t, through.Header.Get("X-Request-Id")); seen.Action != "allow" || seen.WouldAction != "block" {
		t.Fatalf("decision received by the adapter: %+v", seen)
	}
	direct := inline(t, "POST", "/feedback", bad, jsonType)
	if direct.Status != http.StatusAccepted {
		t.Fatalf("agent blocked on an observe route: %d %s", direct.Status, direct.Body)
	}
	record := kit.AgentRecord(t, direct.Header.Get("X-Request-Id"))
	if record.Mode != "observe" || record.Action != "allow" || record.WouldAction != "block" || record.Applied != "allow" {
		t.Fatalf("agent record: %+v", record)
	}
	if got := kit.ShopCounter(t).Routes["POST /feedback"]; got != 2 {
		t.Fatalf("observed requests reached the origin %d times, want 2", got)
	}
}

func TestAdapterAndInProcessEngineChooseTheSameAction(t *testing.T) {
	var samples struct {
		SearchTarget string `json:"search_target"`
	}
	kit.Samples(t, "unicode_samples.json", &samples)
	if samples.SearchTarget == "" {
		t.Fatal("unicode search sample is empty")
	}
	cases := []struct {
		method string
		target string
		body   string
	}{
		{"GET", samples.SearchTarget, ""},
		{"GET", "/search?q=pen&page=0", ""},
		{"GET", "/search?q=pen&page=abc", ""},
		{"GET", "/search?page=2", ""},
		{"GET", "/search?q=pen&q=notebook", ""},
		{"GET", "/search?q=pen&debug=1", ""},
		{"GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", ""},
		{"GET", "/search?q=1%27+OR+%271%27%3D%271", ""},
		{"GET", "/search?q=..%2F..%2Fetc%2Fpasswd", ""},
		{"GET", "/search?q=" + strings.Repeat("a", 101), ""},
		{"GET", "/management", ""},
		{"DELETE", "/search?q=pen", ""},
		{"GET", "/redirect?kind=external", ""},
		{"GET", "/redirect?kind=relative", ""},
		{"GET", "/catalog.json", ""},
		{"GET", "/cookies", ""},
		{"POST", "/orders", `{"sku":"ABC-1234","quantity":2}`},
		{"POST", "/orders", `{"sku":"abc","quantity":2}`},
		{"POST", "/orders", `{"sku":"ABC-1234","quantity":"2"}`},
		{"POST", "/orders", `{"sku":"ABC-1234","quantity":2,"note":"1' OR '1'='1' -- "}`},
		{"POST", "/orders", `{"sku":"ABC-1234","quantity":2,"extra":1}`},
		{"POST", "/orders?debug=1", `{"sku":"ABC-1234","quantity":2}`},
		{"POST", "/orders", `{"sku":"ABC-1234","quantity":1,"note":"` + strings.Repeat("a", 5000) + `"}`},
		{"POST", "/feedback", `{"rating":5,"comment":"good"}`},
		{"POST", "/feedback", `{"rating":0}`},
	}
	type view struct {
		Status  int
		Problem map[string]string
		Origin  int64
		Route   string
		Mode    string
		Action  string
		Would   string
		Source  string
		Level   string
		Reason  string
		Rule    string
		Field   string
		Client  int
		Policy  string
	}
	show := func(reply kit.Reply) map[string]string {
		if reply.Status < 400 {
			return nil
		}
		var body map[string]string
		if err := json.Unmarshal(reply.Body, &body); err != nil {
			t.Fatalf("error body is not JSON: %s", reply.Body)
		}
		delete(body, "request_id")
		return body
	}
	for _, c := range cases {
		name := c.method + " " + c.target + " " + c.body
		if len(name) > 200 {
			name = c.method + " " + c.target + " body of " + strconv.Itoa(len(c.body)) + " bytes"
		}
		t.Run(name, func(t *testing.T) {
			var body []byte
			headers := map[string]string{}
			if c.body != "" {
				body, headers = []byte(c.body), jsonType
			}
			kit.ResetShopCounter(t)
			local := inline(t, c.method, c.target, body, headers)
			record := kit.AgentRecord(t, local.Header.Get("X-Request-Id"))
			left := view{local.Status, show(local), kit.ShopCounter(t).Total, record.RouteID, record.Mode, record.Action, record.WouldAction, record.Origin, record.Severity, record.ReasonCode, record.RuleID, record.Field, record.ClientStatus, record.PolicyVersion}
			kit.ResetShopCounter(t)
			far := adapter(t, c.method, c.target, body, headers)
			d := remote(t, far.Header.Get("X-Request-Id"))
			right := view{far.Status, show(far), kit.ShopCounter(t).Total, d.RouteID, d.Mode, d.Action, d.WouldAction, d.Origin, d.Severity, d.ReasonCode, d.RuleID, d.Field, d.ClientStatus, d.PolicyVersion}
			if !reflect.DeepEqual(left, right) {
				t.Fatalf("in-process engine and HTTP adapter gave different results\nin-process %+v\nadapter    %+v", left, right)
			}
		})
	}
}

func TestBodiesTheContractCannotCarryFailClosedThroughAdapter(t *testing.T) {
	kit.ResetShopCounter(t)
	var samples struct {
		FormBody string `json:"form_body"`
	}
	kit.Samples(t, "unicode_samples.json", &samples)
	if samples.FormBody == "" {
		t.Fatal("unicode form sample is empty")
	}
	form := adapter(t, "POST", "/contact", []byte(samples.FormBody), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if form.Status != http.StatusBadRequest {
		t.Fatalf("form body status %d: %s", form.Status, form.Body)
	}
	var shown map[string]string
	kit.JSON(t, form, &shown)
	if shown["code"] != "BODY_INCOMPLETE" {
		t.Fatalf("reason for the form body: %s", form.Body)
	}
	for name, body := range map[string]string{"duplicate key": `{"sku":"ABC-1234","quantity":1,"quantity":2}`, "truncated JSON": `{"sku":"ABC-1234",`, "root array": `[{"sku":"ABC-1234","quantity":1}]`} {
		if reply := adapter(t, "POST", "/orders", []byte(body), jsonType); reply.Status != http.StatusBadRequest {
			t.Fatalf("%s status %d: %s", name, reply.Status, reply.Body)
		}
	}
	if got := kit.ShopCounter(t).Total; got != 0 {
		t.Fatalf("uninspectable bodies reached the origin: %d", got)
	}
}

func TestCheckResponseOnLiveService(t *testing.T) {
	bases := kit.APIURLs(t)
	doc := contract.Load(t)
	parent := decide(t, bases[0], check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "book"}}, ""))
	ask := func(base, request, decision, body string) kit.Reply {
		return kit.API(t, decider, base, http.MethodPost, "/v1/check-response", []byte(`{"request_id":"`+request+`","parent_decision_id":"`+decision+`","status":200,"media_type":"application/json","body":`+body+`}`))
	}
	ok := ask(bases[1], parent.RequestID, parent.DecisionID, `{"query":"book","page":1,"items":[{"id":"p-7","name":"C++ book","price":175}]}`)
	doc.Validate(t, "ResponseDecision", ok.Body)
	var forward decisionapi.ResponseDecision
	kit.JSON(t, ok, &forward)
	if forward.Action != "forward" || forward.ReasonCode != "RESPONSE_OK" || forward.ParentID != parent.DecisionID {
		t.Fatalf("conforming response: %s", ok.Body)
	}
	leak := ask(bases[0], parent.RequestID, parent.DecisionID, `{"query":"book","page":1,"items":[{"id":"p-7","name":"a","price":1,"cost":90}]}`)
	doc.Validate(t, "ResponseDecision", leak.Body)
	var hold decisionapi.ResponseDecision
	kit.JSON(t, leak, &hold)
	if hold.Action != "hold" || hold.WouldAction != "hold" || hold.ReasonCode != "RESPONSE_FIELD_UNEXPECTED" || strings.Contains(string(leak.Body), "cost") {
		t.Fatalf("response with a private field: %s", leak.Body)
	}
	problem(t, ask(bases[0], parent.RequestID, "dec_unknown_000001", `{}`), 404, "DECISION_UNKNOWN")
	problem(t, ask(bases[0], "req_other_request1", parent.DecisionID, `{}`), 409, "DECISION_MISMATCH")
	blocked := decide(t, bases[0], check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "pen"}, {"page", "0"}}, ""))
	problem(t, ask(bases[1], blocked.RequestID, blocked.DecisionID, `{}`), 409, "DECISION_NOT_ALLOWED")

	kit.ResetShopCounter(t)
	listed := adapter(t, "GET", "/search?q=book", nil, nil)
	if listed.Status != http.StatusOK {
		t.Fatalf("search through the adapter: %d %s", listed.Status, listed.Body)
	}
	var page struct {
		Items []map[string]any `json:"items"`
	}
	kit.JSON(t, listed, &page)
	if len(page.Items) == 0 || listed.Header.Get("X-Waf-Degraded") != "" {
		t.Fatalf("inspected response changed or was served degraded: %s", listed.Body)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		kinds := map[string]string{}
		for _, item := range queued(t, listed.Header.Get("X-Request-Id")) {
			kinds[item.Kind] = item.Class
		}
		if kinds["request"] == "forwarded" && kinds["response"] == "response_forwarded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("adapter did not report the response check outcome: %v", kinds)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestOutcomesAreQueuedOnceAcrossAgents(t *testing.T) {
	bases := kit.APIURLs(t)
	doc := contract.Load(t)
	blocked := decide(t, bases[0], check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "<script>alert(1)</script>"}}, ""))
	event := ids.New("evt_")
	body := report(event, blocked, "block", 403)
	first := kit.API(t, decider, bases[0], http.MethodPost, "/v1/outcomes", body)
	if first.Status != http.StatusAccepted {
		t.Fatalf("first delivery: %d %s", first.Status, first.Body)
	}
	doc.Validate(t, "Receipt", first.Body)
	var accepted, again decisionapi.Receipt
	kit.JSON(t, first, &accepted)
	second := kit.API(t, decider, bases[1], http.MethodPost, "/v1/outcomes", body)
	doc.Validate(t, "Receipt", second.Body)
	kit.JSON(t, second, &again)
	if accepted.Status != "accepted" || again.Status != "duplicate" || again.ReceiptID != accepted.ReceiptID {
		t.Fatalf("deliveries: %+v %+v", accepted, again)
	}
	const workers = 16
	var group sync.WaitGroup
	for i := range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			kit.API(t, decider, bases[i%2], http.MethodPost, "/v1/outcomes", report(ids.New("evt_"), blocked, "block", 403))
		}()
	}
	group.Wait()
	entries := queued(t, blocked.RequestID)
	if len(entries) != 1 {
		t.Fatalf("queue holds %d entries for the same decision", len(entries))
	}
	entry := entries[0]
	if entry.Class != "waf_block" || entry.Origin != "security" || entry.Family != "xss" || entry.RuleID != blocked.RuleID || entry.Caller != "tester-decider" || entry.EventID != event || entry.ReceiptID != accepted.ReceiptID || entry.DecidedAt.IsZero() || entry.ReceivedAt.Before(entry.DecidedAt) {
		t.Fatalf("unexpected queue entry: %+v", entry)
	}
	problem(t, kit.API(t, decider, bases[0], http.MethodPost, "/v1/outcomes", report(event, blocked, "failed", 0)), 409, "EVENT_CONFLICT")
	allowed := decide(t, bases[0], check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "pen"}}, ""))
	problem(t, kit.API(t, decider, bases[1], http.MethodPost, "/v1/outcomes", report(ids.New("evt_"), allowed, "block", 403)), 409, "OUTCOME_MISMATCH")
	ghost := allowed
	ghost.DecisionID = "dec_unknown_000001"
	problem(t, kit.API(t, decider, bases[0], http.MethodPost, "/v1/outcomes", report(ids.New("evt_"), ghost, "allow", 200)), 404, "DECISION_UNKNOWN")
	if reply := kit.API(t, decider, bases[0], http.MethodPost, "/v1/outcomes", report(ids.New("evt_"), allowed, "allow", 403)); reply.Status != http.StatusAccepted {
		t.Fatalf("application denial delivery: %d %s", reply.Status, reply.Body)
	}
	if entries := queued(t, allowed.RequestID); len(entries) != 1 || entries[0].Class != "application_denied" || entries[0].Origin != "policy" {
		t.Fatalf("application denial was not recorded separately: %+v", entries)
	}
	persistence, err := kit.Redis(t).Info(context.Background(), "persistence").Result()
	kit.Infra(t, err, "state store")
	if !strings.Contains(persistence, "aof_enabled:1") || !strings.Contains(persistence, "aof_last_write_status:ok") {
		t.Fatalf("queue is not in durable storage:\n%s", persistence)
	}
}

func TestAdapterReportsWhatItApplied(t *testing.T) {
	sent := map[string]kit.Reply{
		"forwarded/allow/201": adapter(t, "POST", "/orders", []byte(`{"sku":"ABC-1234","quantity":3}`), jsonType),
		"waf_block/block/400": adapter(t, "GET", "/search?q=pen&page=0", nil, nil),
		"waf_block/block/403": adapter(t, "GET", "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil, nil),
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		missing := []string{}
		for want, reply := range sent {
			entries := queued(t, reply.Header.Get("X-Request-Id"))
			got := ""
			if len(entries) == 1 {
				got = entries[0].Class + "/" + entries[0].Applied + "/" + strconv.Itoa(entries[0].HTTPStatus)
			}
			if got != want || entries[0].Caller != "adapter" {
				missing = append(missing, want+" got "+got)
			}
		}
		if len(missing) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("adapter reports are missing: %v", missing)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestActionLifecycleAcrossAgents(t *testing.T) {
	bases := kit.APIURLs(t)
	doc := contract.Load(t)
	seeded := seed(t, 0, 600)
	read := func(base string) decisionapi.Action {
		reply := kit.API(t, manager, base, http.MethodGet, "/v1/actions/"+seeded.ActionID, nil)
		if reply.Status != http.StatusOK {
			t.Fatalf("could not read the action: %d %s", reply.Status, reply.Body)
		}
		doc.Validate(t, "Action", reply.Body)
		var action decisionapi.Action
		kit.JSON(t, reply, &action)
		return action
	}
	if got := read(bases[1]); got.State != decisionapi.StatePending || got.Provider != "local" || got.RouteID != "search-v1" || !got.ExpiresAt.Equal(seeded.ExpiresAt) {
		t.Fatalf("action read from the other agent: %+v", got)
	}
	op := ids.New("op_")
	revoke := func(base, operation, reason string) kit.Reply {
		return kit.API(t, manager, base, http.MethodPost, "/v1/actions/"+seeded.ActionID+"/revoke", []byte(`{"operation_id":"`+operation+`","reason":"`+reason+`"}`))
	}
	first := revoke(bases[0], op, "Shared network verified")
	if first.Status != http.StatusAccepted {
		t.Fatalf("revoke: %d %s", first.Status, first.Body)
	}
	var accepted, again decisionapi.Receipt
	kit.JSON(t, first, &accepted)
	kit.JSON(t, revoke(bases[1], op, "Shared network verified"), &again)
	if accepted.Status != "accepted" || again.Status != "duplicate" || again.ReceiptID != accepted.ReceiptID {
		t.Fatalf("replay: %+v %+v", accepted, again)
	}
	problem(t, revoke(bases[1], op, "Another reason"), 409, "OPERATION_CONFLICT")
	problem(t, revoke(bases[0], ids.New("op_"), "Second request"), 409, "OPERATION_CONFLICT")
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := read(bases[1])
		if got.State == decisionapi.StateRevoked {
			if got.CheckedAt == nil || got.VerificationLevel != "removal_checked" || !got.ExpiresAt.Equal(seeded.ExpiresAt) {
				t.Fatalf("revoked action: %+v", got)
			}
			break
		}
		if got.State != decisionapi.StateRevoking || time.Now().After(deadline) {
			t.Fatalf("revoke did not complete, state %s", got.State)
		}
		time.Sleep(200 * time.Millisecond)
	}
	var replay decisionapi.Receipt
	kit.JSON(t, revoke(bases[0], op, "Shared network verified"), &replay)
	if replay.Status != "duplicate" || replay.ReceiptID != accepted.ReceiptID {
		t.Fatalf("replay after completion: %+v", replay)
	}
	short := seed(t, 1, 1)
	time.Sleep(1500 * time.Millisecond)
	reply := kit.API(t, manager, bases[0], http.MethodGet, "/v1/actions/"+short.ActionID, nil)
	doc.Validate(t, "Action", reply.Body)
	var expired decisionapi.Action
	kit.JSON(t, reply, &expired)
	if expired.State != decisionapi.StateExpired || expired.CheckedAt != nil || expired.VerificationLevel != "none" {
		t.Fatalf("expired action: %s", reply.Body)
	}
}

func TestQuotaAppliesPerIdentity(t *testing.T) {
	base := kit.APIURLs(t)[0]
	limited := 0
	for range 30 {
		reply := kit.API(t, "limited", base, http.MethodPost, "/v1/decide", check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "pen"}}, ""))
		switch reply.Status {
		case http.StatusOK:
		case http.StatusTooManyRequests:
			limited++
			problem(t, reply, 429, "QUOTA_EXCEEDED")
			if reply.Header.Get("Retry-After") == "" {
				t.Fatal("quota response has no Retry-After")
			}
		default:
			t.Fatalf("unexpected status %d: %s", reply.Status, reply.Body)
		}
	}
	if limited == 0 {
		t.Fatal("quota was never applied")
	}
	for range 30 {
		if reply := kit.API(t, decider, base, http.MethodPost, "/v1/decide", check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "pen"}}, "")); reply.Status != http.StatusOK {
			t.Fatalf("another identity was affected by the quota: %d", reply.Status)
		}
	}
}

func TestRedisStoreConformance(t *testing.T) {
	storetest.Run(t, storetest.Harness{Store: decisionapi.NewRedisStore(kit.Redis(t), true), Now: time.Now, Unique: func(prefix string) string { return ids.New(prefix + "_") }})
}

func TestRedisOutcomeQueueForgetsEntriesAfterTheirLifetime(t *testing.T) {
	store := decisionapi.NewRedisStore(kit.Redis(t), true)
	store.SetQueueLifetime(time.Second)
	scope := decisionapi.Scope{Tenant: "demo", Environment: ids.New("queue_")}
	deliver := func(body string) {
		t.Helper()
		entry := decisionapi.OutcomeEntry{EventID: ids.New("evt_"), DecisionID: ids.New("dec_"), Fingerprint: ids.New("print_"), Content: ids.New("content_"), Receipt: ids.New("rcp_"), Entry: []byte(body)}
		if _, status, err := store.Enqueue(context.Background(), scope, entry); err != nil || status != decisionapi.Accepted {
			t.Fatalf("delivery %s: %v %v", body, status, err)
		}
	}
	deliver(`{"n":1}`)
	deliver(`{"n":2}`)
	if items, err := store.Outcomes(context.Background(), scope, 10); err != nil || len(items) != 2 {
		t.Fatalf("queue before the lifetime ended: %q %v", items, err)
	}
	time.Sleep(1200 * time.Millisecond)
	deliver(`{"n":3}`)
	items, err := store.Outcomes(context.Background(), scope, 10)
	if err != nil || len(items) != 1 || string(items[0]) != `{"n":3}` {
		t.Fatalf("queue after the lifetime of its first entries: %q %v", items, err)
	}
}

func TestAPIMetricsAndDataPortSeparation(t *testing.T) {
	decide(t, kit.APIURLs(t)[0], check(ids.New("req_"), "GET", "/search", [][2]string{{"q", "pen"}}, ""))
	metrics := kit.AgentMetrics(t)
	if !strings.Contains(metrics, `waf_api_requests_total{operation="decide",status="200"}`) || !strings.Contains(metrics, "waf_api_replays_total") {
		t.Fatalf("decision service metrics are missing:\n%.600s", metrics)
	}
	target, err := url.Parse(kit.Env(t, "GATEWAY_URL"))
	kit.Infra(t, err, "address")
	for _, path := range []string{"/v1/decide", "/v1/outcomes", "/v1/actions/act_000000000001"} {
		req := kit.Request(t, http.MethodPost, "https://"+target.Host+path, strings.NewReader(`{}`))
		req.Host = kit.Env(t, "GATEWAY_HOST")
		req.Header.Set("Content-Type", "application/json")
		reply := kit.Do(t, kit.Client(kit.Identity(t, req.Host, decider)), req)
		if reply.Status != http.StatusForbidden {
			t.Fatalf("data port answered path %s like the decision service: %d %s", path, reply.Status, reply.Body)
		}
	}
}
