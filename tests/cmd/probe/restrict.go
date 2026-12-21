package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"wafcore/internal/tlsx"
)

func gatewayClient() *http.Client {
	cfg, err := tlsx.Client(os.Getenv("SECRETS_DIR"), os.Getenv("GATEWAY_HOST"), false)
	if err != nil {
		fail("could not set up the gateway connection")
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
}

func visit(client *http.Client, target, cookie string, navigation bool) (int, string, string) {
	req, err := http.NewRequest(http.MethodGet, os.Getenv("GATEWAY_URL")+target, nil)
	if err != nil {
		fail("could not build the request")
	}
	req.Host = os.Getenv("GATEWAY_HOST")
	if navigation {
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := client.Do(req)
	if err != nil {
		fail("could not reach the gateway")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	issued := ""
	for _, line := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(line, "__Host-wafsid=") {
			issued, _, _ = strings.Cut(line, ";")
		}
	}
	return resp.StatusCode, issued, resp.Header.Get("X-Request-Id")
}

func adminJSON(path string, into any) int {
	for _, base := range strings.Split(os.Getenv("AGENT_ADMIN_URLS"), ",") {
		resp, err := apiClient("").Get(base + path)
		if err != nil {
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			if json.NewDecoder(resp.Body).Decode(into) != nil {
				fail("could not read the agent admin response")
			}
			return resp.StatusCode
		}
	}
	return http.StatusNotFound
}

type restrictionView struct {
	ID        string `json:"id"`
	Subject   string `json:"subject"`
	State     string `json:"state"`
	ExpiresAt string `json:"expires_at"`
}

func report(status int, request, cookie string) {
	var record struct {
		Origin        string `json:"origin"`
		SessionRef    string `json:"session_ref"`
		RestrictionID string `json:"restriction_id"`
	}
	if adminJSON("/internal/v1/decisions/"+request, &record) != http.StatusOK {
		fail("decision record not found")
	}
	var page struct {
		Items []restrictionView `json:"items"`
	}
	listed := adminJSON("/internal/v1/enforcement/restrictions?limit=500", &page) == http.StatusOK
	found := restrictionView{}
	for _, item := range page.Items {
		if item.ID == record.RestrictionID {
			found = item
		}
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"status": status, "origin": record.Origin, "cookie": cookie, "restriction_id": record.RestrictionID, "state": found.State, "expires_at": found.ExpiresAt, "listed": listed})
}

func restrict() {
	client := gatewayClient()
	status, cookie, _ := visit(client, "/search?q=book", "", true)
	if status != http.StatusOK || cookie == "" {
		fail(fmt.Sprintf("could not open a session, status %d", status))
	}
	for index := range 5 {
		if status, _, _ := visit(client, "/search?q="+url.QueryEscape(fmt.Sprintf("<script>alert(%d)</script>", index)), cookie, false); status != http.StatusForbidden {
			fail(fmt.Sprintf("attack request was not blocked, status %d", status))
		}
	}
	status, _, request := visit(client, "/search?q=book", cookie, false)
	report(status, request, cookie)
}

func restricted(cookie string) {
	status, _, request := visit(gatewayClient(), "/search?q=book", cookie, false)
	report(status, request, cookie)
}
