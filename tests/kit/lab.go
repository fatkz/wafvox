package kit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type Lab struct {
	t           testing.TB
	Panel       *Panel
	Project     string
	Environment string
	Site        string
	Hostname    string
	AgentID     string
}

type PolicyStatus struct {
	AgentID string `json:"agent_id"`
	SiteID  string `json:"site_id"`
	Running string `json:"running"`
	Shadow  string `json:"shadow"`
	Report  struct {
		AppliedSerial int64  `json:"applied_serial"`
		AppliedLabel  string `json:"applied_label"`
		ShadowSerial  int64  `json:"shadow_serial"`
		Error         string `json:"error"`
	} `json:"report"`
}

func created(t testing.TB, reply Reply, want int) string {
	t.Helper()
	if reply.Status != want {
		t.Fatalf("status %d, want %d: %s", reply.Status, want, reply.Body)
	}
	var body struct {
		ID   string `json:"id"`
		Code string `json:"code"`
	}
	JSON(t, reply, &body)
	if body.ID == "" {
		return body.Code
	}
	return body.ID
}

func labAdmin(t testing.TB, method, path string, body []byte) Reply {
	t.Helper()
	req := Request(t, method, Env(t, "LAB_AGENT_ADMIN_URL")+path, bytes.NewReader(body))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return Do(t, Client(TLS(t, "agent", true)), req)
}

func NewLab(t testing.TB, kind string) *Lab {
	t.Helper()
	p := SignUp(t, "Policy Lab")
	l := &Lab{t: t, Panel: p, Hostname: "lab.example.com"}
	l.Project = created(t, p.Do("POST", p.Org("/projects"), map[string]string{"name": "web"}), 201)
	l.Environment = created(t, p.Do("POST", p.Org("/projects/"+l.Project+"/environments"), map[string]string{"name": kind, "kind": kind}), 201)
	l.Site = created(t, p.Do("POST", p.Org("/environments/"+l.Environment+"/sites"), map[string]string{"name": "lab", "hostname": l.Hostname, "profile": "inline", "origin_url": "https://shop:8443", "origin_server_name": "shop"}), 201)
	return l
}

func (l *Lab) For(t testing.TB) *Lab {
	copied := *l
	copied.t = t
	copied.Panel = l.Panel.For(t)
	return &copied
}

func (l *Lab) Attach() *Lab {
	l.t.Helper()
	if reply := l.Panel.Do("POST", l.Panel.Org("/sites/"+l.Site+"/verify"), map[string]string{"method": "local_demo"}); reply.Status != http.StatusOK {
		l.t.Fatalf("site verification: %d %s", reply.Status, reply.Body)
	}
	code := created(l.t, l.Panel.Do("POST", l.Panel.Org("/sites/"+l.Site+"/enrollment-codes"), map[string]string{}), 201)
	body, _ := json.Marshal(map[string]string{"code": code})
	reply := labAdmin(l.t, "POST", "/__test/enroll", body)
	if reply.Status != http.StatusOK {
		l.t.Fatalf("%s could not enroll the lab agent: %d %s", marker, reply.Status, reply.Body)
	}
	var out struct {
		AgentID string `json:"agent_id"`
	}
	JSON(l.t, reply, &out)
	l.AgentID = out.AgentID
	l.Await("agent attached to the new site", func(s PolicyStatus) bool { return s.AgentID == l.AgentID && s.SiteID == l.Site })
	return l
}

func (l *Lab) Policy(path string) string {
	return l.Panel.Org("/sites/" + l.Site + "/policy" + path)
}

func (l *Lab) Status() PolicyStatus {
	l.t.Helper()
	reply := labAdmin(l.t, "GET", "/internal/v1/policy", nil)
	if reply.Status != http.StatusOK {
		l.t.Fatalf("%s could not read the lab agent status: %d", marker, reply.Status)
	}
	var out PolicyStatus
	JSON(l.t, reply, &out)
	return out
}

func (l *Lab) Await(what string, done func(PolicyStatus) bool) PolicyStatus {
	l.t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	var last PolicyStatus
	for time.Now().Before(deadline) {
		last = l.Status()
		if done(last) {
			return last
		}
		time.Sleep(150 * time.Millisecond)
	}
	l.t.Fatalf("expected state was not reached (%s): %+v", what, last)
	return last
}

func (l *Lab) Running(label string) PolicyStatus {
	l.t.Helper()
	return l.Await("running version "+label, func(s PolicyStatus) bool { return s.Running == label })
}

func (l *Lab) Send(method, target string, body io.Reader, headers map[string]string) Reply {
	l.t.Helper()
	req := Request(l.t, method, Env(l.t, "LAB_AGENT_URL")+target, body)
	req.Host = l.Hostname
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return Do(l.t, Client(TLS(l.t, Env(l.t, "GATEWAY_HOST"), false)), req)
}

func (l *Lab) Record(requestID string) Record {
	l.t.Helper()
	reply := labAdmin(l.t, "GET", "/internal/v1/decisions/"+requestID, nil)
	if reply.Status != http.StatusOK {
		l.t.Fatalf("decision record not found (%s): %d", requestID, reply.Status)
	}
	var record Record
	JSON(l.t, reply, &record)
	return record
}

func (l *Lab) Metrics() string {
	l.t.Helper()
	reply := labAdmin(l.t, "GET", "/metrics", nil)
	if reply.Status != http.StatusOK {
		l.t.Fatalf("%s could not read the lab agent metrics: %d", marker, reply.Status)
	}
	return string(reply.Body)
}

func (l *Lab) Restart() {
	l.t.Helper()
	if reply := labAdmin(l.t, "POST", "/__test/restart", nil); reply.Status != http.StatusAccepted {
		l.t.Fatalf("%s could not restart the lab agent: %d", marker, reply.Status)
	}
	time.Sleep(600 * time.Millisecond)
	client := Client(TLS(l.t, "agent", true))
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Do(Request(l.t, "GET", Env(l.t, "LAB_AGENT_ADMIN_URL")+"/internal/v1/policy", nil))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	l.t.Fatalf("%s lab agent did not come back after restart", marker)
}

func (l *Lab) Tamper(version string) {
	t := l.t
	t.Helper()
	body := fmt.Sprintf(`{"org":%q,"version":%q}`, l.Panel.OrgID, version)
	req := Request(t, http.MethodPost, Env(t, "CONTROL_HOOKS_URL")+"/__test/policy-tamper", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if reply := Do(t, hooks(t), req); reply.Status != http.StatusNoContent {
		t.Fatalf("%s bundle tamper hook: %d %s", marker, reply.Status, reply.Body)
	}
}

func (p *Panel) Invite(role string) *Panel {
	p.t.Helper()
	email := UniqueEmail("member")
	if reply := p.Do("POST", p.Org("/invitations"), map[string]string{"email": email, "role": role}); reply.Status != http.StatusCreated {
		p.t.Fatalf("invitation: %d %s", reply.Status, reply.Body)
	}
	member := NewPanel(p.t)
	token := MailToken(p.t, email, "invitation")
	if reply := member.Do("POST", "/api/v1/invitations/register", map[string]string{"token": token, "name": "Second Approver", "password": PanelPassword}); reply.Status != http.StatusCreated && reply.Status != http.StatusOK {
		p.t.Fatalf("invitation registration: %d %s", reply.Status, reply.Body)
	}
	if reply := member.Login(email, PanelPassword); reply.Status != http.StatusOK {
		p.t.Fatalf("member login: %d %s", reply.Status, reply.Body)
	}
	member.OrgID = p.OrgID
	member.Refresh()
	return member
}

func (l *Lab) Admin(method, path string, body any) Reply {
	l.t.Helper()
	var data []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		Infra(l.t, err, "admin request")
		data = encoded
	}
	return labAdmin(l.t, method, path, data)
}

func (l *Lab) Clock(offsetSeconds int) {
	l.t.Helper()
	if reply := l.Admin("POST", "/__test/clock", map[string]int{"offset_seconds": offsetSeconds}); reply.Status != http.StatusNoContent {
		l.t.Fatalf("%s could not set the lab clock: %d %s", marker, reply.Status, reply.Body)
	}
}

func (l *Lab) ResetEnforcement() {
	l.t.Helper()
	if reply := l.Admin("POST", "/__test/enforcement/reset", nil); reply.Status != http.StatusNoContent {
		l.t.Fatalf("%s could not reset the lab counters: %d %s", marker, reply.Status, reply.Body)
	}
}

type Visitor struct {
	Cookie string
}

func SessionCookie(reply Reply) string {
	for _, line := range reply.Header.Values("Set-Cookie") {
		if strings.HasPrefix(line, "__Host-wafsid=") {
			pair, _, _ := strings.Cut(line, ";")
			return pair
		}
	}
	return ""
}

func (v *Visitor) Headers(navigation bool) map[string]string {
	headers := map[string]string{}
	if navigation {
		headers["Accept"] = "text/html,application/xhtml+xml"
		headers["Sec-Fetch-Mode"] = "navigate"
	}
	if v.Cookie != "" {
		headers["Cookie"] = v.Cookie
	}
	return headers
}

func (l *Lab) Visit(v *Visitor, target string, navigation bool) Reply {
	l.t.Helper()
	reply := l.Send("GET", target, nil, v.Headers(navigation))
	if pair := SessionCookie(reply); pair != "" {
		if strings.HasSuffix(pair, "=") {
			v.Cookie = ""
		} else {
			v.Cookie = pair
		}
	}
	return reply
}
