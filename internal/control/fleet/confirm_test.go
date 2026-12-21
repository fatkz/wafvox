package fleet_test

import (
	"context"
	"strings"
	"testing"

	"wafcore/internal/control/coretest"
	"wafcore/internal/control/fleet"
)

func confirm(t *testing.T, h *harness, hostname string) string {
	t.Helper()
	outcome, err := fleet.ConfirmSite(context.Background(), h.app, hostname)
	if err != nil {
		t.Fatalf("confirmation of %s failed: %v", hostname, err)
	}
	return outcome
}

func TestOperatorConfirmsTheUnverifiedSiteWithTheHostName(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	hostname := coretest.Unique("confirm") + ".example.org"
	environment := k.environment(k.project("web"), "test", "test")
	created := k.site(environment, "shop", hostname)
	neighbour := k.site(environment, "blog", coretest.Unique("confirm")+".example.org")
	expect(t, k.client.Do("POST", k.base+"/sites/"+created.ID+"/enrollment-codes", nil), 409, "SITE_NOT_VERIFIED", "code before the confirmation")
	if got := confirm(t, h, strings.ToUpper(hostname)); got != fleet.SiteConfirmed {
		t.Fatalf("outcome of the first confirmation: %q", got)
	}
	stored := k.lookup(created.ID)
	if !stored.Verified || stored.VerifiedAt == nil || stored.Verification.Method != "operator" {
		t.Fatalf("confirmation was not recorded: %+v", stored)
	}
	if other := k.lookup(neighbour.ID); other.Verified || other.Verification.Method != "none" {
		t.Fatalf("a site with another host name was changed: %+v", other)
	}
	rows := actions(h.audit(k.tenant), "site.verify")
	if len(rows) != 1 {
		t.Fatalf("audit records of the confirmation: %+v", rows)
	}
	row := rows[0]
	if row.ActorType != "system" || row.ActorID != "operator" || row.TargetID != created.ID || !strings.Contains(row.Summary, `"method": "operator"`) || !strings.Contains(row.Summary, `"hostname": "`+hostname+`"`) || strings.Contains(row.Summary, created.Verification.DNSValue) {
		t.Fatalf("audit record of the confirmation: %+v", row)
	}
	k.code(created.ID)
	if got := confirm(t, h, hostname); got != fleet.SiteAlreadyVerified {
		t.Fatalf("outcome of the repeated confirmation: %q", got)
	}
	if again := k.lookup(created.ID); *again.VerifiedAt != *stored.VerifiedAt || again.Verification.Method != "operator" {
		t.Fatalf("repeated confirmation changed the site: %+v", again)
	}
	if rows := actions(h.audit(k.tenant), "site.verify"); len(rows) != 1 {
		t.Fatalf("repeated confirmation wrote an audit record: %+v", rows)
	}
}

func TestOperatorConfirmationOfAnUnknownHostNameChangesNothing(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	environment := k.environment(k.project("web"), "test", "test")
	created := k.site(environment, "shop", coretest.Unique("confirm")+".example.org")
	if got := confirm(t, h, coretest.Unique("absent")+".example.org"); got != fleet.SiteUnknown {
		t.Fatalf("outcome for an unknown host name: %q", got)
	}
	if got := confirm(t, h, "x."+created.Hostname); got != fleet.SiteUnknown {
		t.Fatalf("outcome for a subdomain of a known host name: %q", got)
	}
	if stored := k.lookup(created.ID); stored.Verified || stored.Verification.Method != "none" {
		t.Fatalf("site was changed: %+v", stored)
	}
	if rows := actions(h.audit(k.tenant), "site.verify"); len(rows) != 0 {
		t.Fatalf("audit records without a confirmation: %+v", rows)
	}
}

func TestOperatorConfirmationLeavesAVerifiedSiteOfAnotherOrganisationAlone(t *testing.T) {
	h := setup(t)
	hostname := coretest.Unique("confirm") + ".example.org"
	first := h.tenant()
	proven := first.verifiedSite(hostname)
	before := first.lookup(proven.ID)
	second := h.tenant()
	pending := second.site(second.environment(second.project("web"), "test", "test"), "shop", hostname)
	if got := confirm(t, h, hostname); got != fleet.SiteConfirmed {
		t.Fatalf("outcome: %q", got)
	}
	if after := first.lookup(proven.ID); after.Verification.Method != "dns_txt" || *after.VerifiedAt != *before.VerifiedAt {
		t.Fatalf("verified site of the other organisation was changed: %+v", after)
	}
	if rows := actions(h.audit(first.tenant), "site.verify"); len(rows) != 1 || !strings.Contains(rows[0].Summary, "dns_txt") {
		t.Fatalf("audit records of the other organisation: %+v", rows)
	}
	if stored := second.lookup(pending.ID); !stored.Verified || stored.Verification.Method != "operator" {
		t.Fatalf("unverified site was not confirmed: %+v", stored)
	}
	if rows := actions(h.audit(second.tenant), "site.verify"); len(rows) != 1 || rows[0].TargetID != pending.ID {
		t.Fatalf("audit records of the confirmed organisation: %+v", rows)
	}
}

func TestOperatorConfirmationRefusesAHostNameWithSeveralUnverifiedSites(t *testing.T) {
	h := setup(t)
	hostname := coretest.Unique("confirm") + ".example.org"
	first := h.tenant()
	one := first.site(first.environment(first.project("web"), "test", "test"), "shop", hostname)
	second := h.tenant()
	two := second.site(second.environment(second.project("web"), "test", "test"), "shop", hostname)
	if got := confirm(t, h, hostname); got != fleet.SiteAmbiguous {
		t.Fatalf("outcome: %q", got)
	}
	if a, b := first.lookup(one.ID), second.lookup(two.ID); a.Verified || b.Verified {
		t.Fatalf("an ambiguous confirmation verified a site: %+v %+v", a, b)
	}
	first.verify(one)
	if got := confirm(t, h, hostname); got != fleet.SiteConfirmed {
		t.Fatalf("outcome once one site is left: %q", got)
	}
	if stored := second.lookup(two.ID); stored.Verification.Method != "operator" {
		t.Fatalf("remaining site was not confirmed: %+v", stored)
	}
}

func TestThePanelCannotAskForTheOperatorMethod(t *testing.T) {
	h := setup(t)
	k := h.tenant()
	hostname := coretest.Unique("confirm") + ".example.org"
	created := k.site(k.environment(k.project("web"), "test", "test"), "shop", hostname)
	h.proofs.publish(created.Verification.DNSName, created.Verification.DNSValue)
	h.proofs.serve(200, created.Verification.DNSValue, nil)
	expect(t, k.client.Do("POST", k.base+"/sites/"+created.ID+"/verify", map[string]string{"method": "operator"}), 400, "METHOD_INVALID", "operator method over the interface")
	if stored := k.lookup(created.ID); stored.Verified || stored.Verification.Method != "none" {
		t.Fatalf("site was verified over the interface: %+v", stored)
	}
	if names, urls := h.proofs.seen(); len(names) != 0 || len(urls) != 0 {
		t.Fatalf("refused method made an external query: %v %v", names, urls)
	}
}

func TestHostNameOfTheConfirmationIsChecked(t *testing.T) {
	for raw, want := range map[string]string{"shop.example.org": "shop.example.org", "Shop.Example.ORG": "shop.example.org", "intranet": "intranet"} {
		if got, ok := fleet.Hostname(raw); !ok || got != want {
			t.Fatalf("%q: %q %v", raw, got, ok)
		}
	}
	for _, raw := range []string{"", "shop example.org", "shop.example.org/path", "https://shop.example.org", "-shop.example.org", "shop..example.org", "10.0.0.7", "shop.example.org;id", "'; DROP TABLE sites; --"} {
		if got, ok := fleet.Hostname(raw); ok {
			t.Fatalf("%q was accepted as %q", raw, got)
		}
	}
}
