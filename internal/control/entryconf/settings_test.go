package entryconf

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeAcceptsApprovedFieldsAndWritesThemInOneForm(t *testing.T) {
	in := sampleSettings(KindNginx)
	in.ListenAddress = "2001:0DB8:0000:0000:0000:0000:0000:0010"
	in.Agents = []AgentAddress{{AgentID: sampleAgent, Address: "edge-1.internal.example:8444"}, {AgentID: sampleAgent2, Address: "[2001:DB8::7]:8444"}}
	in.TrustedProxies = []string{"10.1.2.3/8", "2001:db8::1"}
	out, err := Normalize(KindNginx, in)
	if err != nil {
		t.Fatalf("approved settings were refused: %v", err)
	}
	if out.ListenAddress != "2001:db8::10" || out.Agents[1].Address != "[2001:db8::7]:8444" || !reflect.DeepEqual(out.TrustedProxies, []string{"10.0.0.0/8", "2001:db8::1/128"}) {
		t.Fatalf("values were not written in their canonical form: %+v", out)
	}
	again, err := Normalize(KindNginx, out)
	if err != nil || !reflect.DeepEqual(again, out) {
		t.Fatalf("normal form is not stable: %+v %v", again, err)
	}
	defaults := Defaults(KindApache, []string{sampleAgent})
	defaults.Agents[0].Address = "agent:8444"
	if _, err := Normalize(KindApache, defaults); err != nil {
		t.Fatalf("defaults with an agent address were refused: %v", err)
	}
	if _, err := Normalize(KindNginx, Defaults(KindNginx, []string{sampleAgent})); err == nil {
		t.Fatal("defaults without an agent address were accepted")
	}
}

func TestNormalizeRefusesValuesOutsideTheApprovedRanges(t *testing.T) {
	long := "/" + strings.Repeat("a", MaxPathLength)
	many := make([]AgentAddress, MaxAgents+1)
	proxies := make([]string, MaxTrustedProxies+1)
	cases := []struct {
		field  string
		mutate func(s *Settings)
	}{
		{"listen_address", func(s *Settings) { s.ListenAddress = "fe80::1%eth0" }},
		{"listen_address", func(s *Settings) { s.ListenAddress = "localhost" }},
		{"listen_address", func(s *Settings) { s.ListenAddress = "224.0.0.1" }},
		{"listen_port", func(s *Settings) { s.ListenPort = 0 }},
		{"listen_port", func(s *Settings) { s.ListenPort = 65536 }},
		{"listen_port", func(s *Settings) { s.ListenPort = -443 }},
		{"agents", func(s *Settings) { s.Agents = nil }},
		{"agents", func(s *Settings) { s.Agents = many }},
		{"agents", func(s *Settings) { s.Agents[0].AgentID = "not-an-identifier" }},
		{"agents", func(s *Settings) { s.Agents[1].AgentID = s.Agents[0].AgentID }},
		{"agents", func(s *Settings) { s.Agents[1].Address = s.Agents[0].Address }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "agent" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "agent:0" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "agent:08444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "agent:+8444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "agent:65536" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "Agent:8444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "-agent:8444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "[agent]:8444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "2001:db8::7:8444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "0.0.0.0:8444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "10.0.0:8444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "https://agent:8444" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "agent:8444/path" }},
		{"agents", func(s *Settings) { s.Agents[0].Address = "unix:/run/agent.sock" }},
		{"certificate_file", func(s *Settings) { s.CertificateFile = "" }},
		{"certificate_file", func(s *Settings) { s.CertificateFile = "tls.crt" }},
		{"certificate_file", func(s *Settings) { s.CertificateFile = "/etc/tls/../shadow" }},
		{"certificate_file", func(s *Settings) { s.CertificateFile = "/etc//tls.crt" }},
		{"certificate_file", func(s *Settings) { s.CertificateFile = "/etc/tls/" }},
		{"certificate_file", func(s *Settings) { s.CertificateFile = "/etc/./tls.crt" }},
		{"certificate_file", func(s *Settings) { s.CertificateFile = long }},
		{"certificate_key_file", func(s *Settings) { s.CertificateKeyFile = "/etc/my key.pem" }},
		{"agent_ca_file", func(s *Settings) { s.AgentCAFile = "/etc/ca.crt|cat" }},
		{"client_certificate_file", func(s *Settings) { s.ClientCertificateFile = "data:text/plain,x" }},
		{"body_limit_bytes", func(s *Settings) { s.BodyLimitBytes = 0 }},
		{"body_limit_bytes", func(s *Settings) { s.BodyLimitBytes = MaxBodyLimit + 1 }},
		{"body_limit_bytes", func(s *Settings) { s.BodyLimitBytes = -1 }},
		{"connect_timeout_seconds", func(s *Settings) { s.ConnectTimeoutSeconds = 0 }},
		{"connect_timeout_seconds", func(s *Settings) { s.ConnectTimeoutSeconds = MaxConnectTimeout + 1 }},
		{"read_timeout_seconds", func(s *Settings) { s.ReadTimeoutSeconds = 0 }},
		{"read_timeout_seconds", func(s *Settings) { s.ReadTimeoutSeconds = MaxReadTimeout + 1 }},
		{"trusted_proxies", func(s *Settings) { s.TrustedProxies = proxies }},
		{"trusted_proxies", func(s *Settings) { s.TrustedProxies = []string{"0.0.0.0/0"} }},
		{"trusted_proxies", func(s *Settings) { s.TrustedProxies = []string{"::/0"} }},
		{"trusted_proxies", func(s *Settings) { s.TrustedProxies = []string{"all"} }},
		{"trusted_proxies", func(s *Settings) { s.TrustedProxies = []string{"10.0.0.0/33"} }},
		{"trusted_proxies", func(s *Settings) { s.TrustedProxies = []string{"10.0.0.1/8", "10.9.9.9/8"} }},
		{"trusted_proxies", func(s *Settings) { s.TrustedProxies = []string{"fe80::1%eth0/64"} }},
	}
	for _, kind := range Kinds {
		for index, item := range cases {
			settings := sampleSettings(kind)
			item.mutate(&settings)
			_, err := Normalize(kind, settings)
			var field *FieldError
			if !errors.As(err, &field) || field.Field != item.field {
				t.Errorf("%s case %d: expected %s to be refused, saw %v", kind, index, item.field, err)
			}
		}
	}
	if _, err := Normalize("haproxy", sampleSettings(KindNginx)); err == nil {
		t.Error("an unknown entry kind was accepted")
	}
}

func TestEachServerHasItsOwnApprovedFields(t *testing.T) {
	apache := sampleSettings(KindApache)
	apache.AgentServerName = "agent"
	var field *FieldError
	if _, err := Normalize(KindApache, apache); !errors.As(err, &field) || field.Field != "agent_server_name" {
		t.Fatalf("apache accepted a field it never writes: %v", err)
	}
	apache = sampleSettings(KindApache)
	apache.ClientCertificateKeyFile = "/etc/key.pem"
	if _, err := Normalize(KindApache, apache); !errors.As(err, &field) || field.Field != "client_certificate_key_file" {
		t.Fatalf("apache accepted a field it never writes: %v", err)
	}
	nginx := sampleSettings(KindNginx)
	nginx.AgentServerName = ""
	if _, err := Normalize(KindNginx, nginx); !errors.As(err, &field) || field.Field != "agent_server_name" {
		t.Fatalf("nginx draft without the agent certificate name was accepted: %v", err)
	}
	nginx = sampleSettings(KindNginx)
	nginx.ClientCertificateKeyFile = ""
	if _, err := Normalize(KindNginx, nginx); !errors.As(err, &field) || field.Field != "client_certificate_key_file" {
		t.Fatalf("nginx draft without the client key path was accepted: %v", err)
	}
}

func TestChecksReportFieldsEnrolmentConnectionAndPaths(t *testing.T) {
	byID := func(checks []Check) map[string]Check {
		out := map[string]Check{}
		for _, check := range checks {
			out[check.ID] = check
		}
		return out
	}
	settings := sampleSettings(KindNginx)
	agents := []Agent{{ID: sampleAgent, Name: "edge-1", Connected: true}, {ID: sampleAgent2, Name: "edge-2", Connected: true}}
	ready := byID(Checks(KindNginx, true, settings, agents))
	for _, id := range []string{"fields", "site_verified", "agents_enrolled", "agents_connected", "certificate_paths"} {
		if ready[id].State != StatePass {
			t.Errorf("check %s should pass: %+v", id, ready[id])
		}
	}
	if ready["syntax"].State != StateManual || ready["syntax"].Command != "nginx -t" || ready["certificate_paths"].Total != 5 || ready["agents_connected"].Total != 2 {
		t.Fatalf("unexpected check details: %+v", ready)
	}
	agents[1].Connected = false
	silent := byID(Checks(KindNginx, false, settings, agents[:2]))
	if silent["site_verified"].State != StateFail || silent["agents_connected"].State != StateFail || silent["agents_connected"].Count != 1 || silent["agents_enrolled"].State != StatePass {
		t.Fatalf("a silent agent or an unverified site was not reported: %+v", silent)
	}
	gone := byID(Checks(KindNginx, true, settings, agents[:1]))
	if gone["agents_enrolled"].State != StateFail || gone["agents_enrolled"].Count != 1 || gone["agents_enrolled"].Total != 2 {
		t.Fatalf("an agent that is no longer enrolled was not reported: %+v", gone)
	}
	apache := byID(Checks(KindApache, true, sampleSettings(KindApache), agents))
	if apache["syntax"].Command != "httpd -t" || apache["certificate_paths"].Total != 4 || apache["certificate_paths"].State != StatePass {
		t.Fatalf("unexpected apache checks: %+v", apache)
	}
	broken := settings
	broken.CertificateFile = "relative.crt"
	if got := byID(Checks(KindNginx, true, broken, agents)); got["fields"].State != StateFail {
		t.Fatalf("stored settings that no longer validate were not reported: %+v", got)
	}
}

func TestRollbackNamesRestoreCheckAndGracefulReload(t *testing.T) {
	first := Rollback(KindNginx, 0)
	if len(first) != 3 || first[0].ID != "restore" || first[0].Version != nil || first[1].Command != "nginx -t" || first[2].Command != "nginx -s reload" {
		t.Fatalf("unexpected nginx rollback: %+v", first)
	}
	later := Rollback(KindApache, 4)
	if later[0].Version == nil || *later[0].Version != 4 || later[1].ID != "check" || later[1].Command != "httpd -t" || later[2].ID != "reload" || later[2].Command != "httpd -k graceful" {
		t.Fatalf("unexpected apache rollback: %+v", later)
	}
}
