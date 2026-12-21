package mail_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestOwnerConfiguresServerAndPasswordIsWriteOnly(t *testing.T) {
	w := newWorld(t)
	owner := coretest.NewTenant(t, w.app)
	c := w.login(t, owner.UserID)
	f := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "relay secret kept 7"})

	var empty view
	first := c.Do(http.MethodGet, path(owner.OrgID), nil)
	first.JSON(t, &empty)
	if first.Status != http.StatusOK || empty.Configured || empty.Revision != 0 || empty.Last != nil || empty.Queued != 0 || empty.Host != "" || empty.Port != 0 {
		t.Fatalf("without settings the view must be empty: %d %s", first.Status, first.Body)
	}

	saved := c.Do(http.MethodPut, path(owner.OrgID), settings(f, 0))
	if saved.Status != http.StatusOK || strings.Contains(string(saved.Body), f.opts.pass) {
		t.Fatalf("saving failed or returned the password: %d %s", saved.Status, saved.Body)
	}
	var stored view
	saved.JSON(t, &stored)
	if !stored.Configured || !stored.PasswordSet || stored.Revision != 1 || stored.Host != f.host || stored.Port != 587 || stored.Security != "starttls" ||
		stored.Username != "relay-user" || stored.FromAddress != "security@example.com" || stored.FromName != "Shop security" || stored.UpdatedBy == nil || *stored.UpdatedBy != owner.UserID {
		t.Fatalf("saved view is wrong: %s", saved.Body)
	}
	read := c.Do(http.MethodGet, path(owner.OrgID), nil)
	if strings.Contains(string(read.Body), f.opts.pass) || strings.Contains(string(read.Body), "\"password\"") {
		t.Fatalf("the password must never be returned: %s", read.Body)
	}

	kept := settings(f, 1)
	delete(kept, "password")
	kept["from_name"] = "Shop alerts"
	again := c.Do(http.MethodPut, path(owner.OrgID), kept)
	var keptView view
	again.JSON(t, &keptView)
	if again.Status != http.StatusOK || !keptView.PasswordSet || keptView.Revision != 2 || keptView.FromName != "Shop alerts" {
		t.Fatalf("an omitted password must be kept: %d %s", again.Status, again.Body)
	}
	tested := c.Do(http.MethodPost, path(owner.OrgID)+"/test", nil)
	if tested.Status != http.StatusOK || !strings.Contains(string(tested.Body), `"sent"`) {
		t.Fatalf("test mail with the kept password failed: %d %s", tested.Status, tested.Body)
	}
	got := f.received()
	if len(got) != 1 || got[0].Login != "relay-user" || len(got[0].To) != 1 || got[0].To[0] != owner.Email {
		t.Fatalf("the test mail must reach the signed-in person only: %+v", got)
	}

	removed := settings(f, 2)
	removed["password"] = ""
	cleared := c.Do(http.MethodPut, path(owner.OrgID), removed)
	var clearedView view
	cleared.JSON(t, &clearedView)
	if cleared.Status != http.StatusOK || clearedView.PasswordSet {
		t.Fatalf("an empty password must remove the stored one: %d %s", cleared.Status, cleared.Body)
	}
	failed := c.Do(http.MethodPost, path(owner.OrgID)+"/test", nil)
	if failed.Status != http.StatusBadGateway || failed.Code() != "MAIL_SEND_FAILED" || !strings.Contains(string(failed.Body), "auth_failed") {
		t.Fatalf("without the password the login must fail: %d %s", failed.Status, failed.Body)
	}
	if strings.Contains(string(failed.Body), f.opts.pass) {
		t.Fatal("the failure detail contains a secret")
	}
	var after view
	c.Do(http.MethodGet, path(owner.OrgID), nil).JSON(t, &after)
	if after.Last == nil || after.Last.State != "failed" || after.Last.Code != "auth_failed" || after.Last.At == "" {
		t.Fatalf("the last result must show the failed test: %+v", after.Last)
	}
	for _, line := range f.attempts() {
		if strings.Contains(line, "relay secret") && !strings.HasSuffix(line, f.opts.pass) {
			t.Fatalf("unexpected login: %q", line)
		}
	}

	summaries := w.audits(t, owner, "mail.settings_update")
	if len(summaries) != 3 {
		t.Fatalf("each change must be audited, got %v", summaries)
	}
	for _, summary := range summaries {
		if strings.Contains(summary, f.opts.pass) {
			t.Fatalf("the audit log contains the password: %s", summary)
		}
	}
	if !strings.Contains(summaries[0], `"replaced"`) || !strings.Contains(summaries[1], `"kept"`) || !strings.Contains(summaries[2], `"removed"`) {
		t.Fatalf("the audit log must say what happened to the password: %v", summaries)
	}
	if tests := w.audits(t, owner, "mail.test"); len(tests) != 2 {
		t.Fatalf("each test mail must be audited, got %v", tests)
	}

	gone := c.Do(http.MethodDelete, path(owner.OrgID), nil)
	var goneView view
	gone.JSON(t, &goneView)
	if gone.Status != http.StatusOK || goneView.Configured || goneView.PasswordSet || goneView.Host != "" {
		t.Fatalf("delete must remove the settings: %d %s", gone.Status, gone.Body)
	}
	if missing := c.Do(http.MethodDelete, path(owner.OrgID), nil); missing.Status != http.StatusNotFound || missing.Code() != "MAIL_NOT_CONFIGURED" {
		t.Fatalf("deleting nothing must answer 404: %d %s", missing.Status, missing.Body)
	}
	if len(w.audits(t, owner, "mail.settings_delete")) != 1 {
		t.Fatal("removal must be audited")
	}
}

func TestOnlyOwnersAndAdminsReachTheMailSettings(t *testing.T) {
	w := newWorld(t)
	owner := coretest.NewTenant(t, w.app)
	f := newFake(t, fakeOptions{startTLS: true})
	for _, role := range []string{core.RoleAnalyst, core.RoleDeveloper, core.RolePublisher, core.RoleReadOnly} {
		member := coretest.NewMember(t, w.app, owner, role)
		c := w.login(t, member.UserID)
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			var body any
			if method == http.MethodPut {
				body = settings(f, 0)
			}
			if got := c.Do(method, path(owner.OrgID), body); got.Status != http.StatusForbidden || got.Code() != "PERMISSION_DENIED" {
				t.Fatalf("%s %s must be denied: %d %s", role, method, got.Status, got.Body)
			}
		}
		if got := c.Do(http.MethodPost, path(owner.OrgID)+"/test", nil); got.Status != http.StatusForbidden {
			t.Fatalf("%s may not send a test mail: %d", role, got.Status)
		}
	}
	admin := coretest.NewMember(t, w.app, owner, core.RoleAdmin)
	c := w.login(t, admin.UserID)
	if got := c.Do(http.MethodPut, path(owner.OrgID), settings(f, 0)); got.Status != http.StatusOK {
		t.Fatalf("an admin may save the settings: %d %s", got.Status, got.Body)
	}
	stranger := coretest.NewTenant(t, w.app)
	if got := w.login(t, stranger.UserID).Do(http.MethodGet, path(owner.OrgID), nil); got.Status != http.StatusNotFound {
		t.Fatalf("another organisation must not see the settings: %d", got.Status)
	}
}

func TestStoringAPasswordNeedsRecentReauthentication(t *testing.T) {
	w := newWorld(t)
	owner := coretest.NewTenant(t, w.app)
	f := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "relay secret 2"})
	c := w.login(t, owner.UserID)
	w.clock.Advance(11 * time.Minute)
	if got := c.Do(http.MethodPut, path(owner.OrgID), settings(f, 0)); got.Status != http.StatusForbidden || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("an old sign-in may not store a password: %d %s", got.Status, got.Body)
	}
	var none view
	c.Do(http.MethodGet, path(owner.OrgID), nil).JSON(t, &none)
	if none.Configured {
		t.Fatal("a refused save stored the settings")
	}
	plain := settings(f, 0)
	delete(plain, "password")
	if got := c.Do(http.MethodPut, path(owner.OrgID), plain); got.Status != http.StatusOK {
		t.Fatalf("settings without a password need no re-authentication: %d %s", got.Status, got.Body)
	}

	fresh := w.login(t, owner.UserID)
	if got := fresh.Do(http.MethodPut, path(owner.OrgID), settings(f, 1)); got.Status != http.StatusOK {
		t.Fatalf("a recent sign-in may store a password: %d %s", got.Status, got.Body)
	}
	w.clock.Advance(11 * time.Minute)
	other := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "relay secret 2"})
	moved := settings(other, 2)
	delete(moved, "password")
	if got := fresh.Do(http.MethodPut, path(owner.OrgID), moved); got.Status != http.StatusForbidden || got.Code() != "REAUTH_REQUIRED" {
		t.Fatalf("sending a kept password to another host needs re-authentication: %d %s", got.Status, got.Body)
	}
	renamed := settings(f, 2)
	delete(renamed, "password")
	renamed["from_name"] = "Renamed"
	if got := fresh.Do(http.MethodPut, path(owner.OrgID), renamed); got.Status != http.StatusOK {
		t.Fatalf("a change of the sender name needs no re-authentication: %d %s", got.Status, got.Body)
	}
	cleared := settings(f, 3)
	cleared["password"] = ""
	if got := fresh.Do(http.MethodPut, path(owner.OrgID), cleared); got.Status != http.StatusOK {
		t.Fatalf("removing the password needs no re-authentication: %d %s", got.Status, got.Body)
	}
	key := coretest.Client{T: t, Handler: w.handler, Bearer: "wafk_not_a_real_key"}
	if got := key.Do(http.MethodGet, path(owner.OrgID), nil); got.Status != http.StatusUnauthorized && got.Status != http.StatusForbidden {
		t.Fatalf("an API key may not read the settings: %d", got.Status)
	}
}

func TestSavedSettingsAreChecked(t *testing.T) {
	w := newWorld(t)
	owner := coretest.NewTenant(t, w.app)
	c := w.login(t, owner.UserID)
	f := newFake(t, fakeOptions{startTLS: true})
	base := func(change map[string]any) map[string]any {
		out := settings(f, 0)
		delete(out, "password")
		for k, v := range change {
			if v == nil {
				delete(out, k)
				continue
			}
			out[k] = v
		}
		return out
	}
	for _, item := range []struct {
		name   string
		change map[string]any
		status int
		code   string
	}{
		{"host syntax", map[string]any{"host": "bad host"}, 400, "MAIL_HOST_INVALID"},
		{"host missing", map[string]any{"host": nil}, 400, "MAIL_HOST_INVALID"},
		{"host unresolved", map[string]any{"host": "nowhere.example.test"}, 400, "MAIL_HOST_INVALID"},
		{"port", map[string]any{"port": 2526}, 400, "MAIL_PORT_INVALID"},
		{"security", map[string]any{"security": "ssl"}, 400, "MAIL_SECURITY_INVALID"},
		{"from address", map[string]any{"from_address": "a\r\nb@example.com"}, 400, "MAIL_FROM_INVALID"},
		{"from address shape", map[string]any{"from_address": "Shop <shop@example.com>"}, 400, "MAIL_FROM_INVALID"},
		{"from name", map[string]any{"from_name": "Shop\nBcc: x@example.com"}, 400, "MAIL_FROM_INVALID"},
		{"username", map[string]any{"username": "user\r\nRSET"}, 400, "MAIL_USERNAME_INVALID"},
		{"loopback", map[string]any{"host": network.name("127.0.0.1")}, 400, "MAIL_ADDRESS_REFUSED"},
		{"loopback literal", map[string]any{"host": "127.0.0.1"}, 400, "MAIL_ADDRESS_REFUSED"},
		{"metadata", map[string]any{"host": network.name("169.254.169.254")}, 400, "MAIL_ADDRESS_REFUSED"},
		{"metadata literal", map[string]any{"host": "169.254.169.254"}, 400, "MAIL_ADDRESS_REFUSED"},
		{"public without encryption", map[string]any{"host": network.name("93.184.216.34"), "security": "none"}, 400, "MAIL_ADDRESS_REFUSED"},
		{"stale", map[string]any{"revision": 4}, 409, "STALE_REVISION"},
	} {
		got := c.Do(http.MethodPut, path(owner.OrgID), base(item.change))
		if got.Status != item.status || got.Code() != item.code {
			t.Fatalf("%s: want %d %s, got %d %s", item.name, item.status, item.code, got.Status, got.Body)
		}
	}
	var none view
	c.Do(http.MethodGet, path(owner.OrgID), nil).JSON(t, &none)
	if none.Configured {
		t.Fatal("a refused save stored the settings")
	}
	private := base(map[string]any{"security": "none", "port": 25})
	got := c.Do(http.MethodPut, path(owner.OrgID), private)
	if got.Status != http.StatusOK {
		t.Fatalf("a private relay without encryption must be allowed: %d %s", got.Status, got.Body)
	}
	public := base(map[string]any{"host": network.name("93.184.216.34"), "revision": 1})
	if got := c.Do(http.MethodPut, path(owner.OrgID), public); got.Status != http.StatusOK {
		t.Fatalf("a public server with STARTTLS must be allowed: %d %s", got.Status, got.Body)
	}
	if got := c.Do(http.MethodPut, path(owner.OrgID), base(map[string]any{"revision": 1})); got.Status != http.StatusConflict || got.Code() != "STALE_REVISION" {
		t.Fatalf("an old revision must be refused: %d %s", got.Status, got.Body)
	}
}

func TestTestMailIsLimitedAndReportsFailures(t *testing.T) {
	w := newWorld(t)
	owner := coretest.NewTenant(t, w.app)
	c := w.login(t, owner.UserID)
	if got := c.Do(http.MethodPost, path(owner.OrgID)+"/test", nil); got.Status != http.StatusConflict || got.Code() != "MAIL_NOT_CONFIGURED" {
		t.Fatalf("a test without settings must answer 409: %d %s", got.Status, got.Body)
	}
	f := newFake(t, fakeOptions{startTLS: true})
	w.configure(t, c, owner.OrgID, f)
	f.down()
	for i := range 6 {
		got := c.Do(http.MethodPost, path(owner.OrgID)+"/test", nil)
		if got.Status != http.StatusBadGateway || got.Code() != "MAIL_SEND_FAILED" || !strings.Contains(string(got.Body), `"detail":"connect_failed"`) {
			t.Fatalf("test %d against a stopped server: %d %s", i+1, got.Status, got.Body)
		}
	}
	if got := c.Do(http.MethodPost, path(owner.OrgID)+"/test", nil); got.Status != http.StatusTooManyRequests || got.Code() != "TEST_RATE_LIMITED" {
		t.Fatalf("the seventh test in a minute must be refused: %d %s", got.Status, got.Body)
	}
}
