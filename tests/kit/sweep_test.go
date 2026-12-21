package kit

import (
	"encoding/base32"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wafcore/internal/authn"
)

type fixedRun int

func (f fixedRun) Run() int {
	return int(f)
}

func TestMain(m *testing.M) {
	Main(m)
}

func isolate(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	t.Setenv("KIT_PENDING_DIR", directory)
	return directory
}

func slugOf(t *testing.T, p *Panel) string {
	t.Helper()
	var organisation struct {
		Slug string `json:"slug"`
	}
	reply := p.Do("GET", p.Org(""), nil)
	JSON(t, reply, &organisation)
	if reply.Status != http.StatusOK || organisation.Slug == "" {
		t.Fatalf("setup: organisation could not be read: %d %s", reply.Status, reply.Body)
	}
	return organisation.Slug
}

func memberships(t *testing.T, p *Panel) int {
	t.Helper()
	var session struct {
		Memberships []struct {
			OrganizationID string `json:"organization_id"`
		} `json:"memberships"`
	}
	reply := p.Do("GET", "/api/v1/auth/session", nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("session: %d %s", reply.Status, reply.Body)
	}
	JSON(t, reply, &session)
	return len(session.Memberships)
}

func expectDeleted(t *testing.T, label, email, organisation string) {
	t.Helper()
	again := NewPanel(t)
	if login := again.Login(email, PanelPassword); login.Status != http.StatusOK {
		t.Fatalf("%s: the owner can no longer sign in after the sweep: %d %s", label, login.Status, login.Body)
	}
	if left := memberships(t, again); left != 0 {
		t.Fatalf("%s: the owner still has %d memberships after the sweep", label, left)
	}
	again.OrgID = organisation
	if reply := again.Do("GET", again.Org(""), nil); reply.Status != http.StatusNotFound || reply.Code() != "ORGANIZATION_UNKNOWN" {
		t.Fatalf("%s: the organisation still answers after the sweep: %d %s", label, reply.Status, reply.Body)
	}
	for _, path := range []string{"/usage/summary?period=hour", "/alerts", "/alert-webhooks", "/alert-deliveries", "/traffic/summary?period=hour", "/projects"} {
		if reply := again.Do("GET", again.Org(path), nil); reply.Status == http.StatusOK {
			t.Fatalf("%s: %s still answers after the sweep: %s", label, path, reply.Body)
		}
	}
}

func expectAlive(t *testing.T, label string, p *Panel) {
	t.Helper()
	if reply := p.Do("GET", p.Org(""), nil); reply.Status != http.StatusOK {
		t.Fatalf("%s: the organisation does not answer: %d %s", label, reply.Status, reply.Body)
	}
}

func TestSweepDeletesEveryOrganisationSignedUpThroughTheKit(t *testing.T) {
	isolate(t)
	plain := SignUp(t, "Sweep Plain")
	lab := NewLab(t, "test")
	staff := Staff(t, "operator")
	direct := NewPanel(t)
	directEmail := UniqueEmail("direct")
	if reply := direct.Do("POST", "/api/v1/auth/signup", map[string]string{"email": directEmail, "name": "Direct Owner", "password": PanelPassword, "organization_name": "Sweep Direct"}); reply.Status != http.StatusAccepted {
		t.Fatalf("setup: direct signup: %d %s", reply.Status, reply.Body)
	}
	if reply := direct.Do("POST", "/api/v1/auth/verify-email", map[string]string{"token": MailToken(t, directEmail, "verify"), "password": PanelPassword}); reply.Status != http.StatusOK {
		t.Fatalf("setup: direct verification: %d %s", reply.Status, reply.Body)
	}
	if reply := direct.Login(directEmail, PanelPassword); reply.Status != http.StatusOK {
		t.Fatalf("setup: direct login: %d %s", reply.Status, reply.Body)
	}
	direct.Refresh()
	expired := SignUp(t, "Sweep Expired")
	if reply := expired.Do("POST", "/api/v1/auth/logout", map[string]string{}); reply.Status >= 400 {
		t.Fatalf("setup: logout: %d %s", reply.Status, reply.Body)
	}
	left := SignUp(t, "Sweep Left")
	if reply := left.Do("DELETE", left.Org(""), map[string]any{"confirm_slug": slugOf(t, left), "reason": "the test removed its own organisation"}); reply.Status != http.StatusOK {
		t.Fatalf("setup: own deletion: %d %s", reply.Status, reply.Body)
	}
	unverified := NewPanel(t)
	unverifiedEmail := UniqueEmail("unverified")
	if reply := unverified.Do("POST", "/api/v1/auth/signup", map[string]string{"email": unverifiedEmail, "name": "Never Verified", "password": PanelPassword, "organization_name": "Sweep Unverified"}); reply.Status != http.StatusAccepted {
		t.Fatalf("setup: unverified signup: %d %s", reply.Status, reply.Body)
	}
	locked := SignUp(t, "Sweep Locked")
	amend(locked.Email, func(known *account) {
		known.Password = "a password the owner no longer uses 77"
	})
	member := plain.Invite("developer")

	got := Sweep(120 * time.Second)
	if want := (Summary{Deleted: 6, Gone: 1, Refused: 1}); got != want {
		t.Fatalf("sweep summary: got %+v, want %+v", got, want)
	}
	expectAlive(t, "an owner whose password changed", locked)
	if reply := locked.Do("DELETE", locked.Org(""), map[string]any{"confirm_slug": slugOf(t, locked), "reason": "the test removes what the sweep was refused"}); reply.Status != http.StatusOK {
		t.Fatalf("cleanup: %d %s", reply.Status, reply.Body)
	}
	late := NewPanel(t)
	if login := late.Login(unverifiedEmail, PanelPassword); login.Status != http.StatusOK {
		t.Fatalf("the owner who never verified cannot sign in after the sweep: %d %s", login.Status, login.Body)
	}
	if left := memberships(t, late); left != 0 {
		t.Fatalf("the owner who never verified still has %d memberships after the sweep", left)
	}
	expectDeleted(t, "plain", plain.Email, plain.OrgID)
	expectDeleted(t, "lab", lab.Panel.Email, lab.Panel.OrgID)
	expectDeleted(t, "direct", directEmail, direct.OrgID)
	expectDeleted(t, "expired", expired.Email, expired.OrgID)
	if reply := lab.Panel.Do("GET", lab.Panel.Org("/sites/"+lab.Site), nil); reply.Status == http.StatusOK {
		t.Fatalf("the site of a swept organisation still answers: %s", reply.Body)
	}
	if reply := staff.Do("GET", staff.Org(""), nil); reply.Status == http.StatusOK {
		t.Fatalf("the organisation of a staff account with a second step still answers: %s", reply.Body)
	}
	if login := NewPanel(t).Login(member.Email, PanelPassword); login.Status != http.StatusOK {
		t.Fatalf("an invited member can no longer sign in after the sweep: %d %s", login.Status, login.Body)
	}
	if again := Sweep(120 * time.Second); again != (Summary{}) {
		t.Fatalf("a second sweep found work again: %+v", again)
	}
}

func TestSweepNeverChangesTheResultOfTheRun(t *testing.T) {
	isolate(t)
	for _, code := range []int{0, 1, 3} {
		owner := SignUp(t, "Sweep Result")
		if got := run(fixedRun(code), false); got != code {
			t.Fatalf("the run ended with %d but the sweep returned %d", code, got)
		}
		expectDeleted(t, "after a run", owner.Email, owner.OrgID)
	}
}

func TestDeferredOrganisationsAreDeletedByALaterRun(t *testing.T) {
	directory := isolate(t)
	owner := SignUp(t, "Sweep Deferred")
	if got := run(fixedRun(2), true); got != 2 {
		t.Fatalf("a deferred run changed the result: %d", got)
	}
	expectAlive(t, "right after a deferred run", owner)
	files, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("a deferred run should leave one record file, found %v (%v)", files, err)
	}
	if got := Sweep(120 * time.Second); got != (Summary{}) {
		t.Fatalf("a record file younger than the waiting time was used: %+v", got)
	}
	expectAlive(t, "before the waiting time passed", owner)
	old := time.Now().Add(-2 * deferAge)
	if err := os.Chtimes(files[0], old, old); err != nil {
		t.Fatal(err)
	}
	if got := Sweep(120 * time.Second); got != (Summary{Deleted: 1}) {
		t.Fatalf("sweep of a deferred organisation: %+v", got)
	}
	expectDeleted(t, "deferred", owner.Email, owner.OrgID)
	if files, _ := filepath.Glob(filepath.Join(directory, "*")); len(files) != 0 {
		t.Fatalf("record files were left behind: %v", files)
	}
}

func TestASecondStepTurnedOnByATestDoesNotStopTheSweep(t *testing.T) {
	isolate(t)
	owner := SignUp(t, "Sweep Own Step")
	var enrolled struct {
		Secret string `json:"secret"`
	}
	reply := owner.Do(http.MethodPost, "/api/v1/auth/mfa/enroll", map[string]string{})
	JSON(t, reply, &enrolled)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(enrolled.Secret, "="))
	if reply.Status != http.StatusOK || err != nil {
		t.Fatalf("setup: enrolment: %d %s %v", reply.Status, reply.Body, err)
	}
	if reply := owner.Do(http.MethodPost, "/api/v1/auth/mfa/activate", map[string]string{"code": authn.TOTPCode(secret, authn.TOTPStepAt(time.Now()))}); reply.Status != http.StatusOK {
		t.Fatalf("setup: activation: %d %s", reply.Status, reply.Body)
	}
	if got := Sweep(120 * time.Second); got != (Summary{Deleted: 1}) {
		t.Fatalf("sweep of an owner with a second step: %+v", got)
	}
	if reply := owner.Do(http.MethodGet, owner.Org(""), nil); reply.Status != http.StatusNotFound || reply.Code() != "ORGANIZATION_UNKNOWN" {
		t.Fatalf("the organisation still answers after the sweep: %d %s", reply.Status, reply.Body)
	}
}

func TestOrganisationsOfARunThatNeverEndedAreDeletedLater(t *testing.T) {
	directory := isolate(t)
	owner := SignUp(t, "Sweep Killed")
	files, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("a running test binary should keep its records on disk, found %v (%v)", files, err)
	}
	drain()
	journal = fmt.Sprintf("%d-%s", time.Now().UnixNano(), Token(4))
	if got := Sweep(120 * time.Second); got != (Summary{}) {
		t.Fatalf("the records of a binary that may still run were used: %+v", got)
	}
	old := time.Now().Add(-2 * deferAge)
	if err := os.Chtimes(files[0], old, old); err != nil {
		t.Fatal(err)
	}
	if got := Sweep(120 * time.Second); got != (Summary{Deleted: 1}) {
		t.Fatalf("sweep of the records of a binary that never ended: %+v", got)
	}
	expectDeleted(t, "never ended", owner.Email, owner.OrgID)
	if files, _ := filepath.Glob(filepath.Join(directory, "*")); len(files) != 0 {
		t.Fatalf("record files were left behind: %v", files)
	}
}

func TestSweepStopsAtItsTimeLimit(t *testing.T) {
	isolate(t)
	owner := SignUp(t, "Sweep Late")
	started := time.Now()
	got := Sweep(time.Nanosecond)
	if got != (Summary{TimedOut: 1}) {
		t.Fatalf("a sweep without time: %+v", got)
	}
	if spent := time.Since(started); spent > 5*time.Second {
		t.Fatalf("a sweep without time still took %s", spent)
	}
	expectAlive(t, "after a sweep without time", owner)
	if got := Sweep(120 * time.Second); got != (Summary{Deleted: 1}) {
		t.Fatalf("the organisation that ran out of time was not kept for the next sweep: %+v", got)
	}
	expectDeleted(t, "late", owner.Email, owner.OrgID)
}
