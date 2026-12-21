package stage17

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"wafcore/tests/kit"
)

type entryDraftView struct {
	Kind   string `json:"kind"`
	Agents []struct {
		ID string `json:"id"`
	} `json:"agents"`
	Current *struct {
		Version  int    `json:"version"`
		FileName string `json:"file_name"`
		Content  string `json:"content"`
	} `json:"current"`
	Previous *struct {
		Version int `json:"version"`
	} `json:"previous"`
	Diff   string `json:"diff"`
	Checks []struct {
		ID      string `json:"id"`
		State   string `json:"state"`
		Command string `json:"command"`
	} `json:"checks"`
	Ready    bool `json:"ready"`
	Rollback []struct {
		ID      string `json:"id"`
		Command string `json:"command"`
		Version *int   `json:"version"`
	} `json:"rollback"`
}

func entryDraftSettings(kind, agent string, port int) map[string]any {
	out := map[string]any{
		"listen_address":              "",
		"listen_port":                 port,
		"agents":                      []map[string]string{{"agent_id": agent, "address": "agent:8444"}},
		"agent_server_name":           "",
		"certificate_file":            "/run/secrets/waf/front/tls.crt",
		"certificate_key_file":        "/run/secrets/waf/front/tls.key",
		"agent_ca_file":               "/run/secrets/waf/upstream/ca.crt",
		"client_certificate_file":     "/run/secrets/waf/upstream/client.pem",
		"client_certificate_key_file": "",
		"body_limit_bytes":            1 << 20,
		"connect_timeout_seconds":     1,
		"read_timeout_seconds":        30,
		"trusted_proxies":             []string{"172.31.250.0/24"},
		"stream_paths": []map[string]string{
			{"path": "/ws/", "kind": "websocket", "match": "prefix"},
			{"path": "/events", "kind": "sse", "match": "exact"},
		},
		"stream_timeout_seconds": 1800,
	}
	if kind == "nginx" {
		out["agent_server_name"] = "agent"
		out["client_certificate_file"] = "/run/secrets/waf/upstream/tls.crt"
		out["client_certificate_key_file"] = "/run/secrets/waf/upstream/tls.key"
	}
	return out
}

func entryDraftCheck(view entryDraftView, id string) string {
	for _, check := range view.Checks {
		if check.ID == id {
			return check.State
		}
	}
	return ""
}

func entryDraftRead(t *testing.T, reply kit.Reply, status int) entryDraftView {
	t.Helper()
	if reply.Status != status {
		t.Fatalf("entry draft: status %d, want %d: %s", reply.Status, status, reply.Body)
	}
	var out entryDraftView
	kit.JSON(t, reply, &out)
	return out
}

func TestEntryDraftForTheLabSiteThroughTheStack(t *testing.T) {
	lab := kit.NewLab(t, "test").Attach()
	path := lab.Panel.Org("/sites/" + lab.Site + "/entry-drafts")

	empty := entryDraftRead(t, lab.Panel.Do("GET", path, nil), http.StatusOK)
	if empty.Kind != "nginx" || empty.Current != nil || len(empty.Agents) != 1 || empty.Agents[0].ID != lab.AgentID {
		t.Fatalf("unexpected view before the first draft: %+v", empty)
	}

	hostile := entryDraftSettings("nginx", lab.AgentID, 8443)
	hostile["certificate_file"] = "/run/secrets/waf/front/tls.crt; include /etc/passwd"
	if reply := lab.Panel.Do("POST", path, map[string]any{"kind": "nginx", "settings": hostile}); reply.Status != http.StatusBadRequest || reply.Code() != "ENTRY_SETTINGS_INVALID" {
		t.Fatalf("a hostile path was not refused: %d %s", reply.Status, reply.Body)
	}
	if reply := lab.Panel.Do("POST", path, `{"kind":"nginx","settings":{},"content":"server {}"}`); reply.Status != http.StatusBadRequest || reply.Code() != "JSON_INVALID" {
		t.Fatalf("free text beside the approved fields was not refused: %d %s", reply.Status, reply.Body)
	}

	wild := entryDraftSettings("nginx", lab.AgentID, 8443)
	wild["stream_paths"] = []map[string]string{{"path": "/ws/ { proxy_ssl_verify off; }", "kind": "websocket", "match": "prefix"}}
	if reply := lab.Panel.Do("POST", path, map[string]any{"kind": "nginx", "settings": wild}); reply.Status != http.StatusBadRequest || reply.Code() != "ENTRY_SETTINGS_INVALID" {
		t.Fatalf("a hostile stream path was not refused: %d %s", reply.Status, reply.Body)
	}

	first := entryDraftRead(t, lab.Panel.Do("POST", path, map[string]any{"kind": "nginx", "settings": entryDraftSettings("nginx", lab.AgentID, 9443)}), http.StatusCreated)
	final := entryDraftRead(t, lab.Panel.Do("POST", path, map[string]any{"kind": "nginx", "settings": entryDraftSettings("nginx", lab.AgentID, 8443)}), http.StatusCreated)
	if first.Current == nil || final.Current == nil || final.Current.Version != first.Current.Version+1 || final.Previous == nil || final.Previous.Version != first.Current.Version {
		t.Fatalf("versions did not follow each other: %+v %+v", first.Current, final.Current)
	}
	if !strings.Contains(final.Diff, "\n-  listen 9443 ssl;\n+  listen 8443 ssl;\n") || !strings.Contains(final.Current.Content, "server_name lab.example.com;") {
		t.Fatalf("unexpected diff or content:\n%s\n%s", final.Diff, final.Current.Content)
	}
	for _, want := range []string{
		"  location /ws/ {\n    proxy_http_version 1.1;\n    proxy_set_header Upgrade $http_upgrade;\n    proxy_set_header Connection \"upgrade\";\n",
		"  location = /events {\n    proxy_buffering off;\n    proxy_cache off;\n    proxy_read_timeout 1800s;\n",
	} {
		if !strings.Contains(final.Current.Content, want) {
			t.Fatalf("the nginx draft lacks the stream lines %q:\n%s", want, final.Current.Content)
		}
	}
	if len(final.Rollback) != 4 || final.Rollback[3].ID != "streams" || final.Rollback[0].Version == nil || *final.Rollback[0].Version != first.Current.Version || final.Rollback[1].Command != "nginx -t" || final.Rollback[2].Command != "nginx -s reload" {
		t.Fatalf("unexpected rollback steps: %+v", final.Rollback)
	}

	apache := entryDraftRead(t, lab.Panel.Do("POST", path, map[string]any{"kind": "apache", "settings": entryDraftSettings("apache", lab.AgentID, 8443)}), http.StatusCreated)
	if apache.Current == nil || apache.Current.Version != 1 || !strings.Contains(apache.Current.Content, "ServerName lab.example.com") {
		t.Fatalf("unexpected apache draft: %+v", apache.Current)
	}
	for _, want := range []string{" timeout=1800 upgrade=websocket\n", " timeout=1800 flushpackets=on\n", "  ProxyPass \"/ws/\" \"balancer://waf_sockets_", "  ProxyPass \"/events\" \"balancer://waf_events_"} {
		if !strings.Contains(apache.Current.Content, want) {
			t.Fatalf("the apache draft lacks the stream lines %q:\n%s", want, apache.Current.Content)
		}
	}
	if entryDraftCheck(apache, "stream_modules") != "manual" || entryDraftCheck(apache, "stream_version") != "manual" {
		t.Fatalf("the apache check list does not name what the stream lines need: %+v", apache.Checks)
	}

	deadline := time.Now().Add(40 * time.Second)
	for _, kind := range []string{"nginx", "apache"} {
		for {
			view := entryDraftRead(t, lab.Panel.Do("GET", path+"?kind="+kind, nil), http.StatusOK)
			if view.Ready {
				for _, id := range []string{"fields", "site_verified", "agents_enrolled", "agents_connected", "certificate_paths"} {
					if entryDraftCheck(view, id) != "pass" {
						t.Fatalf("%s: check %s did not pass: %+v", kind, id, view.Checks)
					}
				}
				if os.Getenv("ENTRY_DRAFT_EMIT") == "1" {
					line, err := json.Marshal(map[string]string{"kind": kind, "file_name": view.Current.FileName, "content": view.Current.Content})
					kit.Infra(t, err, "draft output")
					fmt.Println("ENTRY_DRAFT " + string(line))
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s draft did not become ready, checks: %+v", kind, view.Checks)
			}
			time.Sleep(time.Second)
		}
	}
}
