package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"wafcore/internal/ids"
	"wafcore/internal/tlsx"
)

func proto(target string) {
	cfg, err := tlsx.Client(os.Getenv("SECRETS_DIR"), "shop.example.com", false)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	req.Host = "shop.example.com"
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not reach the front")
		os.Exit(2)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	json.NewEncoder(os.Stdout).Encode(map[string]any{"proto": resp.Proto, "status": resp.StatusCode})
}

func served(client *http.Client, base string) (float64, error) {
	resp, err := client.Get(base + "/metrics")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	for _, line := range strings.Split(string(body), "\n") {
		if value, ok := strings.CutPrefix(line, "waf_request_duration_seconds_count "); ok {
			return strconv.ParseFloat(value, 64)
		}
	}
	return 0, errors.New("metric not found")
}

func spread(target string) {
	dir := os.Getenv("SECRETS_DIR")
	front, err := tlsx.Client(dir, "shop.example.com", false)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	admin, err := tlsx.Client(dir, "agent", true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	adminClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: admin}}
	frontClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: front}}
	bases := strings.Split(os.Getenv("AGENT_ADMIN_URLS"), ",")
	before := make([]float64, len(bases))
	for i, base := range bases {
		if before[i], err = served(adminClient, base); err != nil {
			fmt.Fprintln(os.Stderr, "could not read the agent metric")
			os.Exit(2)
		}
	}
	statuses := map[string]int{}
	for range 60 {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Host = "shop.example.com"
		resp, err := frontClient.Do(req)
		if err != nil {
			statuses["error"]++
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		statuses[strconv.Itoa(resp.StatusCode)]++
	}
	deltas := make([]float64, len(bases))
	for i, base := range bases {
		after, err := served(adminClient, base)
		if err != nil {
			fmt.Fprintln(os.Stderr, "could not read the agent metric")
			os.Exit(2)
		}
		deltas[i] = after - before[i]
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"deltas": deltas, "statuses": statuses})
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(2)
}

func apiClient(role string) *http.Client {
	dir := os.Getenv("SECRETS_DIR")
	if role != "" {
		dir = filepath.Join(dir, "identities", role)
	}
	cfg, err := tlsx.Client(dir, "agent", true)
	if err != nil {
		fail(err.Error())
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func post(client *http.Client, target, body string, want int) map[string]any {
	resp, err := client.Post(target, "application/json", strings.NewReader(body))
	if err != nil {
		fail("could not reach the decision service")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != want {
		fail(fmt.Sprintf("unexpected status %d: %s", resp.StatusCode, data))
	}
	out := map[string]any{}
	json.Unmarshal(data, &out)
	return out
}

func outcome() {
	base := strings.Split(os.Getenv("AGENT_API_URLS"), ",")[0]
	client := apiClient("decider")
	request, event := ids.New("req_"), ids.New("evt_")
	decision := post(client, base+"/v1/decide", `{"request_id":"`+request+`","host":"shop.example.com","method":"GET","path":"/search","query":[{"name":"q","value":"pen"},{"name":"page","value":"0"}],"client":{"source":"socket","address":"192.0.2.25"},"coverage":"no_body"}`, http.StatusOK)
	id, _ := decision["decision_id"].(string)
	receipt := post(client, base+"/v1/outcomes", `{"event_id":"`+event+`","decision_id":"`+id+`","request_id":"`+request+`","applied":"block","http_status":400,"observed_at":"`+time.Now().UTC().Format(time.RFC3339)+`"}`, http.StatusAccepted)
	json.NewEncoder(os.Stdout).Encode(map[string]any{"request_id": request, "event_id": event, "receipt_id": receipt["receipt_id"], "status": receipt["status"]})
}

func queued(request string) {
	base := strings.Split(os.Getenv("AGENT_ADMIN_URLS"), ",")[0]
	resp, err := apiClient("").Get(base + "/internal/v1/outcomes?limit=500")
	if err != nil {
		fail("could not reach the agent admin endpoint")
	}
	defer resp.Body.Close()
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&page) != nil {
		fail(fmt.Sprintf("could not read the queue, status %d", resp.StatusCode))
	}
	found := []map[string]any{}
	for _, item := range page.Items {
		if item["request_id"] == request {
			found = append(found, map[string]any{"event_id": item["event_id"], "class": item["class"], "receipt_id": item["receipt_id"]})
		}
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"items": found})
}

func latency(count int) {
	base := strings.Split(os.Getenv("AGENT_API_URLS"), ",")[0]
	client := apiClient("decider")
	samples := make([]time.Duration, 0, count)
	for index := range count + 20 {
		body := `{"request_id":"` + ids.New("req_") + `","host":"shop.example.com","method":"GET","path":"/search","query":[{"name":"q","value":"pen"},{"name":"page","value":"2"}],"client":{"source":"socket","address":"192.0.2.25"},"coverage":"no_body"}`
		started := time.Now()
		resp, err := client.Post(base+"/v1/decide", "application/json", strings.NewReader(body))
		if err != nil {
			fail("could not reach the decision service")
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fail(fmt.Sprintf("unexpected status %d", resp.StatusCode))
		}
		if index >= 20 {
			samples = append(samples, time.Since(started))
		}
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	at := func(q float64) float64 {
		return float64(samples[int(q*float64(len(samples)-1))].Microseconds()) / 1000
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"count": len(samples), "p50_ms": at(0.50), "p95_ms": at(0.95), "p99_ms": at(0.99), "max_ms": at(1)})
}

type panel struct {
	client *http.Client
	base   string
	origin string
	csrf   string
}

func newPanel() *panel {
	cfg, err := tlsx.Client(os.Getenv("SECRETS_DIR"), "control", false)
	if err != nil {
		fail(err.Error())
	}
	jar, _ := cookiejar.New(nil)
	return &panel{client: &http.Client{Timeout: 20 * time.Second, Jar: jar, Transport: &http.Transport{TLSClientConfig: cfg}}, base: os.Getenv("CONTROL_URL"), origin: os.Getenv("CONTROL_PUBLIC_URL")}
}

func (p *panel) do(method, path string, body any, want int) map[string]any {
	var reader io.Reader
	if body != nil {
		data, _ := json.Marshal(body)
		reader = strings.NewReader(string(data))
	}
	req, err := http.NewRequest(method, p.base+path, reader)
	if err != nil {
		fail(err.Error())
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", p.origin)
		req.Header.Set("X-CSRF-Token", p.csrf)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		fail("could not reach the control service")
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != want {
		fmt.Fprintf(os.Stderr, "%s %s status %d, want %d: %s\n", method, path, resp.StatusCode, want, data)
		os.Exit(1)
	}
	out := map[string]any{}
	if len(data) > 0 && data[0] == '[' {
		var items []any
		json.Unmarshal(data, &items)
		out["items"] = items
		return out
	}
	json.Unmarshal(data, &out)
	return out
}

func mailToken(recipient, kind string) string {
	cfg, err := tlsx.Client(os.Getenv("SECRETS_DIR"), "control", true)
	if err != nil {
		fail(err.Error())
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	resp, err := client.Get(os.Getenv("CONTROL_HOOKS_URL") + "/__test/mailbox?to=" + url.QueryEscape(recipient))
	if err != nil {
		fail("could not reach the test mailbox")
	}
	defer resp.Body.Close()
	var page struct {
		Items []struct {
			Kind string `json:"kind"`
			Body string `json:"body"`
		} `json:"items"`
	}
	json.NewDecoder(resp.Body).Decode(&page)
	for _, item := range page.Items {
		if _, after, found := strings.Cut(item.Body, "token="); found && item.Kind == kind {
			return strings.FieldsFunc(after, func(r rune) bool { return r == ' ' || r == '\n' || r == '\r' || r == '&' })[0]
		}
	}
	fmt.Fprintln(os.Stderr, "mail not found")
	os.Exit(1)
	return ""
}

const panelPassword = "correct horse battery staple 42"

func (p *panel) login(email string) string {
	answer := p.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": panelPassword}, http.StatusOK)
	p.csrf, _ = answer["csrf_token"].(string)
	session := p.do("GET", "/api/v1/auth/session", nil, http.StatusOK)
	memberships, _ := session["memberships"].([]any)
	if len(memberships) == 0 {
		fail("membership not found")
	}
	first, _ := memberships[0].(map[string]any)
	org, _ := first["organization_id"].(string)
	return org
}

func tenantCode() {
	p := newPanel()
	email := "edge-" + strings.ToLower(ids.New("")[10:]) + "@example.com"
	p.do("POST", "/api/v1/auth/signup", map[string]string{"email": email, "name": "Edge Owner", "password": panelPassword, "organization_name": "Edge Organization"}, http.StatusAccepted)
	p.do("POST", "/api/v1/auth/verify-email", map[string]string{"token": mailToken(email, "verify"), "password": panelPassword}, http.StatusOK)
	org := p.login(email)
	base := "/api/v1/orgs/" + org
	project, _ := p.do("POST", base+"/projects", map[string]string{"name": "web"}, http.StatusCreated)["id"].(string)
	environment, _ := p.do("POST", base+"/projects/"+project+"/environments", map[string]string{"name": "test", "kind": "test"}, http.StatusCreated)["id"].(string)
	site, _ := p.do("POST", base+"/environments/"+environment+"/sites", map[string]string{"name": "shop", "hostname": "shop.example.com", "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop"}, http.StatusCreated)["id"].(string)
	p.do("POST", base+"/sites/"+site+"/verify", map[string]string{"method": "local_demo"}, http.StatusOK)
	code, _ := p.do("POST", base+"/sites/"+site+"/enrollment-codes", map[string]string{}, http.StatusCreated)["code"].(string)
	json.NewEncoder(os.Stdout).Encode(map[string]string{"email": email, "organization_id": org, "site_id": site, "code": code})
}

func agentNames(email string) {
	p := newPanel()
	org := p.login(email)
	listed := p.do("GET", "/api/v1/orgs/"+org+"/agents", nil, http.StatusOK)
	out := []map[string]any{}
	items, _ := listed["items"].([]any)
	for _, item := range items {
		agent, _ := item.(map[string]any)
		out = append(out, map[string]any{"name": agent["name"], "status": agent["status"], "connected": agent["connected"], "version": agent["version"], "policy_version": agent["policy_version"]})
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"agents": out})
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "tenant-code" {
		tenantCode()
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "agent-names" {
		agentNames(os.Args[2])
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "latency" {
		count, err := strconv.Atoi(os.Args[2])
		if err != nil || count < 10 || count > 20000 {
			fail("sample count must be 10-20000")
		}
		latency(count)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "outcome" {
		outcome()
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "queued" {
		queued(os.Args[2])
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "restrict" {
		restrict()
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "restricted" {
		restricted(os.Args[2])
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "proto" {
		proto(os.Args[2])
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "agents" {
		agents()
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "spread" {
		spread(os.Args[2])
		return
	}
	if len(os.Args) != 2 || (os.Args[1] != "counter" && os.Args[1] != "reset" && os.Args[1] != "writes") {
		fmt.Fprintln(os.Stderr, "usage: probe counter|reset|agents|proto <url>|spread <url>|outcome|queued <request>|latency <count>|tenant-code|agent-names <email>|restrict|restricted <cookie>")
		os.Exit(2)
	}
	cfg, err := tlsx.Client(os.Getenv("SECRETS_DIR"), "shop", true)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	method, path, want := http.MethodGet, "/__test/counter", http.StatusOK
	switch os.Args[1] {
	case "reset":
		method, path, want = http.MethodPost, "/__test/reset", http.StatusNoContent
	case "writes":
		path = "/__test/writes"
	}
	req, err := http.NewRequest(method, os.Getenv("SHOP_HOOKS_URL")+path, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "could not reach the origin test hook")
		os.Exit(2)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != want {
		fmt.Fprintf(os.Stderr, "unexpected status %d\n", resp.StatusCode)
		os.Exit(1)
	}
	if os.Args[1] == "reset" {
		fmt.Println(`{"reset":true}`)
		return
	}
	var counter map[string]any
	if err := json.Unmarshal(body, &counter); err != nil {
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(counter)
}
