package kit

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wafcore/internal/tlsx"
)

const marker = "INFRA-ERROR"

type Counter struct {
	Total  int64            `json:"total"`
	Routes map[string]int64 `json:"routes"`
}

type Reply struct {
	Status int
	Proto  string
	Header http.Header
	Body   []byte
}

type Record struct {
	RequestID     string `json:"request_id"`
	DecisionID    string `json:"decision_id"`
	RouteID       string `json:"route_id"`
	PolicyVersion string `json:"policy_version"`
	Mode          string `json:"mode"`
	Action        string `json:"action"`
	WouldAction   string `json:"would_action"`
	Origin        string `json:"origin"`
	Severity      string `json:"severity"`
	ReasonCode    string `json:"reason_code"`
	RuleID        string `json:"rule_id"`
	Field         string `json:"field"`
	ClientStatus  int    `json:"client_status"`
	Applied       string `json:"applied"`
	HTTPStatus    int    `json:"http_status"`
	EngineNS      int64  `json:"engine_ns"`
	TotalNS       int64  `json:"total_ns"`
	UpstreamNS    int64  `json:"upstream_ns"`
	ClientSource  string `json:"client_source"`
	ShadowVersion string `json:"shadow_version"`
	ShadowRoute   string `json:"shadow_route"`
	ShadowAction  string `json:"shadow_action"`
	ShadowReason  string `json:"shadow_reason"`
	SessionRef    string `json:"session_ref"`
	Enforcement   string `json:"enforcement"`
	RestrictionID string `json:"restriction_id"`
	ClientAddress string `json:"client_address"`

	ResponseAction string `json:"response_action"`
	ResponseWould  string `json:"response_would"`
	ResponseReason string `json:"response_reason"`
	ResponseField  string `json:"response_field"`
	UploadFiles    int    `json:"upload_files"`
	UploadState    string `json:"upload_state"`
	UploadJob      string `json:"upload_job"`
}

type Seen struct {
	Method     string              `json:"method"`
	Path       string              `json:"path"`
	RawQuery   string              `json:"raw_query"`
	Host       string              `json:"host"`
	Proto      string              `json:"proto"`
	Headers    map[string][]string `json:"headers"`
	ClientName string              `json:"client_name"`
	BodyLength int                 `json:"body_length"`
	BodySHA256 string              `json:"body_sha256"`
}

func Infra(t testing.TB, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s %s: %v", marker, what, err)
	}
}

func Env(t testing.TB, key string) string {
	t.Helper()
	value := os.Getenv(key)
	if value == "" {
		t.Fatalf("%s environment variable is not set: %s", marker, key)
	}
	return value
}

func Secret(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(Env(t, "SECRETS_DIR"), name))
	Infra(t, err, "secret file")
	return strings.TrimRight(string(data), "\r\n")
}

func TLS(t testing.TB, serverName string, identity bool) *tls.Config {
	t.Helper()
	cfg, err := tlsx.Client(Env(t, "SECRETS_DIR"), serverName, identity)
	Infra(t, err, "TLS configuration")
	return cfg
}

func Client(cfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, ForceAttemptHTTP2: false},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func Do(t testing.TB, client *http.Client, req *http.Request) Reply {
	t.Helper()
	resp, err := client.Do(req)
	Infra(t, err, req.Method+" "+req.URL.Host)
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	Infra(t, err, "response body")
	return Reply{Status: resp.StatusCode, Proto: resp.Proto, Header: resp.Header, Body: body}
}

func Request(t testing.TB, method, url string, body io.Reader) *http.Request {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	Infra(t, err, "request")
	return req
}

func JSON(t testing.TB, reply Reply, into any) {
	t.Helper()
	if err := json.Unmarshal(reply.Body, into); err != nil {
		t.Fatalf("response is not JSON (status %d): %v", reply.Status, err)
	}
}

func hooksClient(t testing.TB) *http.Client {
	t.Helper()
	return Client(TLS(t, "shop", true))
}

func ShopCounter(t testing.TB) Counter {
	t.Helper()
	reply := Do(t, hooksClient(t), Request(t, http.MethodGet, Env(t, "SHOP_HOOKS_URL")+"/__test/counter", nil))
	if reply.Status != http.StatusOK {
		t.Fatalf("could not read the origin counter, status %d", reply.Status)
	}
	var counter Counter
	JSON(t, reply, &counter)
	return counter
}

func ResetShopCounter(t testing.TB) {
	t.Helper()
	reply := Do(t, hooksClient(t), Request(t, http.MethodPost, Env(t, "SHOP_HOOKS_URL")+"/__test/reset", nil))
	if reply.Status != http.StatusNoContent {
		t.Fatalf("could not reset the origin counter, status %d", reply.Status)
	}
}

func ShopLast(t testing.TB) Seen {
	t.Helper()
	reply := Do(t, hooksClient(t), Request(t, http.MethodGet, Env(t, "SHOP_HOOKS_URL")+"/__test/last", nil))
	if reply.Status != http.StatusOK {
		t.Fatalf("could not read the last request seen by the origin, status %d", reply.Status)
	}
	var seen Seen
	JSON(t, reply, &seen)
	return seen
}

func Gateway(t testing.TB) *http.Client {
	t.Helper()
	return Client(TLS(t, Env(t, "GATEWAY_HOST"), false))
}

func GatewayRequest(t testing.TB, method, target string, body io.Reader) *http.Request {
	t.Helper()
	req := Request(t, method, Env(t, "GATEWAY_URL")+target, body)
	req.Host = Env(t, "GATEWAY_HOST")
	return req
}

func adminClient(t testing.TB) *http.Client {
	t.Helper()
	return Client(TLS(t, "agent", true))
}

func adminURLs(t testing.TB) []string {
	t.Helper()
	if list := os.Getenv("AGENT_ADMIN_URLS"); list != "" {
		return strings.Split(list, ",")
	}
	return []string{Env(t, "AGENT_ADMIN_URL")}
}

func AgentRecord(t testing.TB, requestID string) Record {
	t.Helper()
	client := adminClient(t)
	reached := 0
	for _, base := range adminURLs(t) {
		resp, err := client.Do(Request(t, http.MethodGet, base+"/internal/v1/decisions/"+requestID, nil))
		if err != nil {
			continue
		}
		reached++
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		var record Record
		if err := json.Unmarshal(body, &record); err != nil {
			t.Fatalf("decision record is not JSON: %v", err)
		}
		return record
	}
	if reached == 0 {
		t.Fatalf("%s no agent admin endpoint was reachable", marker)
	}
	t.Fatalf("decision record was not found on any agent (%s)", requestID)
	return Record{}
}

func AgentCounts(t testing.TB) map[string]float64 {
	t.Helper()
	client := adminClient(t)
	totals := map[string]float64{}
	reached := 0
	for _, base := range adminURLs(t) {
		resp, err := client.Do(Request(t, http.MethodGet, base+"/metrics", nil))
		if err != nil {
			continue
		}
		reached++
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		for _, line := range strings.Split(string(body), "\n") {
			if !strings.HasPrefix(line, "waf_requests_total{") {
				continue
			}
			name, value, ok := strings.Cut(line, "} ")
			if !ok {
				continue
			}
			var number float64
			if _, err := fmt.Sscanf(value, "%g", &number); err == nil {
				totals[name+"}"] += number
				totals["total"] += number
			}
		}
	}
	if reached == 0 {
		t.Fatalf("%s no agent admin endpoint was reachable", marker)
	}
	return totals
}

func AgentMetrics(t testing.TB) string {
	t.Helper()
	reply := Do(t, adminClient(t), Request(t, http.MethodGet, Env(t, "AGENT_ADMIN_URL")+"/metrics", nil))
	if reply.Status != http.StatusOK {
		t.Fatalf("could not read the metrics endpoint, status %d", reply.Status)
	}
	return string(reply.Body)
}

func Samples(t testing.TB, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	Infra(t, err, "sample data")
	Infra(t, json.Unmarshal(data, into), "sample data "+name)
}
