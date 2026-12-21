package mail_test

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
	"wafcore/internal/control/coretest"
)

func TestTwoSendersDeliverEachMailOnce(t *testing.T) {
	w := newWorld(t)
	owner := coretest.NewTenant(t, w.app)
	f := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "relay secret 3"})
	w.configure(t, w.login(t, owner.UserID), owner.OrgID, f)
	recipient := coretest.Email("alerts")
	const total = 16
	for i := range total {
		w.put(t, owner.OrgID, recipient, "alert", fmt.Sprintf("Alert number %02d", i))
	}
	for _, item := range w.deliveries(t, recipient) {
		if item.State != "queued" || item.OrgID == nil || *item.OrgID != owner.OrgID || item.ServerOrg == nil || *item.ServerOrg != owner.OrgID {
			t.Fatalf("an alert mail of an organisation with a server must be queued for it: %+v", item)
		}
	}
	other := newService(t, w.app)
	var group sync.WaitGroup
	for _, sender := range []interface {
		DeliverOne(context.Context) (bool, error)
	}{w.service, other} {
		group.Add(1)
		go func() {
			defer group.Done()
			for {
				more, err := sender.DeliverOne(context.Background())
				if err != nil {
					t.Errorf("delivery round failed: %v", err)
					return
				}
				if !more {
					return
				}
			}
		}()
	}
	group.Wait()
	counted := subjects(f.received())
	for i := range total {
		if counted[fmt.Sprintf("Alert number %02d", i)] != 1 {
			t.Fatalf("every mail must be delivered exactly once: %v", counted)
		}
	}
	for _, item := range w.deliveries(t, recipient) {
		if item.State != "sent" || item.Attempts != 1 || item.SentAt == nil || item.LastError != "" {
			t.Fatalf("a delivered mail must be marked sent: %+v", item)
		}
	}
	var status view
	w.login(t, owner.UserID).Do(http.MethodGet, path(owner.OrgID), nil).JSON(t, &status)
	if status.Last == nil || status.Last.State != "sent" || status.Queued != 0 {
		t.Fatalf("the status must show the last delivery: %+v", status)
	}
}

func TestStoppedServerIsRetriedWithBackoffUpToFiveAttempts(t *testing.T) {
	w := newWorld(t)
	owner := coretest.NewTenant(t, w.app)
	f := newFake(t, fakeOptions{startTLS: true, user: "relay-user", pass: "relay secret 4"})
	w.configure(t, w.login(t, owner.UserID), owner.OrgID, f)
	f.down()
	recipient := coretest.Email("retry")
	w.put(t, owner.OrgID, recipient, "alert", "Retried alert")
	drain(t, w.service)
	first := w.only(t, recipient)
	if first.State != "queued" || first.Attempts != 1 || first.LastError != "connect_failed" {
		t.Fatalf("a failed attempt must stay queued with its error: %+v", first)
	}
	var status view
	w.login(t, owner.UserID).Do(http.MethodGet, path(owner.OrgID), nil).JSON(t, &status)
	if status.Queued != 1 || status.Last == nil || status.Last.State != "failed" || status.Last.Code != "connect_failed" {
		t.Fatalf("the status must show the queued mail and the failure: %+v", status)
	}
	drain(t, w.service)
	if again := w.only(t, recipient); again.Attempts != 1 {
		t.Fatalf("a mail may not be retried before its backoff: %+v", again)
	}
	w.clock.Advance(backoff[0] + time.Second)
	f.up()
	drain(t, w.service)
	if done := w.only(t, recipient); done.State != "sent" || done.Attempts != 2 || done.LastError != "" {
		t.Fatalf("the retry must deliver the mail: %+v", done)
	}
	if counted := subjects(f.received()); counted["Retried alert"] != 1 {
		t.Fatalf("the retried mail must arrive once: %v", counted)
	}

	f.down()
	lost := coretest.Email("lost")
	w.put(t, owner.OrgID, lost, "alert", "Lost alert")
	for _, wait := range append([]time.Duration{0}, backoff...) {
		w.clock.Advance(wait + time.Second)
		drain(t, w.service)
	}
	final := w.only(t, lost)
	if final.State != "failed" || final.Attempts != 5 || final.LastError != "connect_failed" {
		t.Fatalf("after five attempts the mail must be marked failed: %+v", final)
	}
	w.clock.Advance(time.Hour)
	f.up()
	drain(t, w.service)
	if after := w.only(t, lost); after.State != "failed" || after.Attempts != 5 {
		t.Fatalf("a failed mail is not retried again: %+v", after)
	}
}

func TestResetMailGoesThroughTheOldestOrganisationWithAServer(t *testing.T) {
	w := newWorld(t)
	person := coretest.NewTenant(t, w.app)
	second := coretest.NewTenant(t, w.app)
	third := coretest.NewTenant(t, w.app)
	ctx := context.Background()
	for i, tenant := range []coretest.Tenant{second, third} {
		err := w.app.Tx(ctx, tenant.OrgID, tenant.UserID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "INSERT INTO waf.memberships (org_id, user_id, role, created_at) VALUES ($1, $2, 'admin', now() + $3::interval)", tenant.OrgID, person.UserID, fmt.Sprintf("%d hours", i+1))
			return err
		})
		if err != nil {
			t.Fatalf("membership could not be added: %v", err)
		}
	}
	secondServer := newFake(t, fakeOptions{startTLS: true})
	thirdServer := newFake(t, fakeOptions{startTLS: true})
	w.configure(t, w.login(t, third.UserID), third.OrgID, thirdServer)
	w.configure(t, w.login(t, second.UserID), second.OrgID, secondServer)

	guest := &coretest.Client{T: t, Handler: w.handler, Remote: "192.0.2.77:40000"}
	if got := guest.Do(http.MethodPost, "/api/v1/auth/password/forgot", map[string]string{"email": person.Email}); got.Status != http.StatusAccepted {
		t.Fatalf("reset request failed: %d %s", got.Status, got.Body)
	}
	reset := w.only(t, person.Email)
	if reset.Kind != "reset" || reset.OrgID != nil || reset.ServerOrg == nil || *reset.ServerOrg != second.OrgID || reset.State != "queued" {
		t.Fatalf("the reset mail must be queued for the oldest organisation with a server: %+v", reset)
	}
	drain(t, w.service)
	if got := secondServer.received(); len(got) != 1 || got[0].To[0] != person.Email {
		t.Fatalf("the reset mail must go through the second organisation's server: %+v", got)
	}
	if len(thirdServer.received()) != 0 {
		t.Fatal("the reset mail went through a younger organisation")
	}
	if done := w.only(t, person.Email); done.State != "sent" {
		t.Fatalf("the reset mail must be sent: %+v", done)
	}
}

func TestMailWithoutAServerStaysStored(t *testing.T) {
	w := newWorld(t)
	owner := coretest.NewTenant(t, w.app)
	c := w.login(t, owner.UserID)
	invitee := coretest.Email("invitee")
	if got := c.Do(http.MethodPost, "/api/v1/orgs/"+owner.OrgID+"/invitations", map[string]string{"email": invitee, "role": core.RoleDeveloper}); got.Status != http.StatusCreated {
		t.Fatalf("invitation failed: %d %s", got.Status, got.Body)
	}
	stored := w.only(t, invitee)
	if stored.Kind != "invitation" || stored.State != "stored" || stored.OrgID == nil || *stored.OrgID != owner.OrgID || stored.ServerOrg != nil {
		t.Fatalf("an invitation without a server must stay stored with its organisation: %+v", stored)
	}
	guest := &coretest.Client{T: t, Handler: w.handler, Remote: "192.0.2.78:40000"}
	if got := guest.Do(http.MethodPost, "/api/v1/auth/password/forgot", map[string]string{"email": owner.Email}); got.Status != http.StatusAccepted {
		t.Fatalf("reset request failed: %d %s", got.Status, got.Body)
	}
	drain(t, w.service)
	if after := w.only(t, invitee); after.State != "stored" || after.Attempts != 0 {
		t.Fatalf("a stored mail is not sent: %+v", after)
	}
	if reset := w.only(t, owner.Email); reset.State != "stored" || reset.ServerOrg != nil {
		t.Fatalf("a reset mail without any server must stay stored: %+v", reset)
	}

	f := newFake(t, fakeOptions{startTLS: true})
	w.configure(t, c, owner.OrgID, f)
	second := coretest.Email("invitee")
	if got := c.Do(http.MethodPost, "/api/v1/orgs/"+owner.OrgID+"/invitations", map[string]string{"email": second, "role": core.RoleDeveloper}); got.Status != http.StatusCreated {
		t.Fatalf("invitation failed: %d %s", got.Status, got.Body)
	}
	if queued := w.only(t, second); queued.State != "queued" || queued.ServerOrg == nil || *queued.ServerOrg != owner.OrgID {
		t.Fatalf("an invitation with a server must be queued: %+v", queued)
	}
	if got := c.Do(http.MethodDelete, path(owner.OrgID), nil); got.Status != http.StatusOK {
		t.Fatalf("delete failed: %d %s", got.Status, got.Body)
	}
	drain(t, w.service)
	if back := w.only(t, second); back.State != "stored" {
		t.Fatalf("removing the server must keep its queued mails stored: %+v", back)
	}
	if len(f.received()) != 0 {
		t.Fatal("a mail went out after the server was removed")
	}
	if first := w.only(t, invitee); first.State != "stored" {
		t.Fatalf("older stored mails are not sent when a server is added: %+v", first)
	}
}
