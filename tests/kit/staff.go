package kit

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/authn"
)

func AssignStaff(t testing.TB, email, role string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"email": email, "role": role})
	Infra(t, err, "staff assignment")
	reply := Do(t, hooks(t), Request(t, http.MethodPost, Env(t, "CONTROL_HOOKS_URL")+"/__test/staff", bytes.NewReader(body)))
	if reply.Status != http.StatusNoContent {
		t.Fatalf("%s could not assign the platform staff role: %d %s", marker, reply.Status, reply.Body)
	}
}

func (p *Panel) SecondStep() {
	p.t.Helper()
	var enrolled struct {
		Secret string `json:"secret"`
	}
	reply := p.Do(http.MethodPost, "/api/v1/auth/mfa/enroll", map[string]string{})
	JSON(p.t, reply, &enrolled)
	if reply.Status != http.StatusOK || enrolled.Secret == "" {
		p.t.Fatalf("second step enrolment: %d %s", reply.Status, reply.Body)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(enrolled.Secret, "="))
	if err != nil {
		p.t.Fatalf("second step secret: %v", err)
	}
	var activated struct {
		Codes []string `json:"recovery_codes"`
	}
	reply = p.Do(http.MethodPost, "/api/v1/auth/mfa/activate", map[string]string{"code": authn.TOTPCode(secret, authn.TOTPStepAt(time.Now()))})
	JSON(p.t, reply, &activated)
	if reply.Status != http.StatusOK || len(activated.Codes) == 0 {
		p.t.Fatalf("second step activation: %d %s", reply.Status, reply.Body)
	}
	p.Do(http.MethodPost, "/api/v1/auth/logout", map[string]string{})
	if login := p.Login(p.Email, PanelPassword); login.Status != http.StatusOK {
		p.t.Fatalf("login before the second step: %d %s", login.Status, login.Body)
	}
	var verified struct {
		CSRF string `json:"csrf_token"`
	}
	reply = p.Do(http.MethodPost, "/api/v1/auth/mfa/verify", map[string]string{"code": activated.Codes[0]})
	JSON(p.t, reply, &verified)
	if reply.Status != http.StatusOK || verified.CSRF == "" {
		p.t.Fatalf("second step: %d %s", reply.Status, reply.Body)
	}
	p.CSRF = verified.CSRF
}

func Staff(t testing.TB, role string) *Panel {
	t.Helper()
	p := SignUp(t, "Platform Staff")
	AssignStaff(t, p.Email, role)
	p.SecondStep()
	return p
}
