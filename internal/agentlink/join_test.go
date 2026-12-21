package agentlink

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func joinSample() string {
	return "wafj_" + strings.Repeat("0a", 8) + "_" + strings.Repeat("1b", 32)
}

func TestJoinUsesItsOwnRouteAndKeepsThePrivateKeyLocal(t *testing.T) {
	f, link := start(t)
	sample := joinSample()
	id, err := link.Join(context.Background(), sample, "edge-7", "1.2.3")
	if err != nil {
		t.Fatalf("join failed: %v", err)
	}
	if id.AgentID != f.agentID || id.OrganizationID != "org-1" || id.SiteID != "site-1" || id.EnvironmentID != "env-1" || id.Hostname != "shop.example.com" || id.NotAfter.Before(time.Now().Add(29*24*time.Hour)) {
		t.Fatalf("unexpected identity: %+v", id)
	}
	if len(f.paths) != 1 || f.paths[0] != "/agent/v1/join" || f.peers[0] != "" {
		t.Fatalf("unexpected request: paths %v, peer %q", f.paths, f.peers)
	}
	sent := f.bodies[0]
	if strings.Contains(sent, "PRIVATE KEY") || !strings.Contains(sent, "CERTIFICATE REQUEST") || !strings.Contains(sent, `"token":"`+sample+`"`) || strings.Contains(sent, `"code"`) || !strings.Contains(sent, `"name":"edge-7"`) || !strings.Contains(sent, `"version":"1.2.3"`) {
		t.Fatalf("unexpected join request body, length %d", len(sent))
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := id.Save(dir); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil || loaded.AgentID != id.AgentID || string(loaded.KeyPEM) != string(id.KeyPEM) {
		t.Fatalf("joined identity read from disk: %+v %v", loaded, err)
	}
}

func TestJoinReportsRefusalWithoutEchoingTheToken(t *testing.T) {
	f, link := start(t)
	sample := joinSample()
	f.status = http.StatusForbidden
	_, err := link.Join(context.Background(), sample, "edge-7", "1.2.3")
	var rejected *Rejected
	if !errors.As(err, &rejected) || rejected.Status != 403 || rejected.Code != "ENROLLMENT_REJECTED" {
		t.Fatalf("unexpected refusal error: %v", err)
	}
	if strings.Contains(err.Error(), sample) || strings.Contains(err.Error(), sample[5:21]) {
		t.Fatal("refusal error repeats the presented value")
	}
	f.status, f.foreign = 0, true
	if _, err := link.Join(context.Background(), sample, "edge-7", "1.2.3"); err == nil {
		t.Fatal("certificate issued for another key was accepted")
	}
	f.foreign = false
	link.Base = "https://127.0.0.1:1"
	_, err = link.Join(context.Background(), sample, "edge-7", "1.2.3")
	var again *Rejected
	if err == nil || errors.As(err, &again) || strings.Contains(err.Error(), sample) {
		t.Fatalf("unreachable control plane: %v", err)
	}
}
