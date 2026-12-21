package storetest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/enforce"
)

func (k *kit) imposition(kind, subject string, ttl time.Duration) enforce.Imposition {
	return enforce.Imposition{
		Tenant: k.tenant, Environment: k.environment, Host: host, Method: method, Route: route, Kind: kind, Subject: subject,
		ID: fmt.Sprintf("rst_manual_%06d", k.serial.Add(1)), ExpiresAt: k.clock.Now().Add(ttl), Reason: "manual block", Actor: "oncall",
	}
}

func (k *kit) impose(in enforce.Imposition) (enforce.Restriction, bool) {
	k.t.Helper()
	item, created, err := k.engines[0].Impose(context.Background(), in)
	if err != nil {
		k.t.Fatalf("manual restriction error: %v", err)
	}
	return item, created
}

func (k *kit) imposed(in enforce.Imposition) enforce.Restriction {
	k.t.Helper()
	item, created := k.impose(in)
	if !created {
		k.t.Fatalf("manual restriction was not created: %+v", item)
	}
	return item
}

func identical(t *testing.T, got, want enforce.Restriction) {
	t.Helper()
	same(t, got, want)
	revoked := got.RevokedAt == nil && want.RevokedAt == nil || got.RevokedAt != nil && want.RevokedAt != nil && got.RevokedAt.Equal(*want.RevokedAt)
	if got.Tenant != want.Tenant || got.Environment != want.Environment || got.Host != want.Host || got.Method != want.Method || got.Route != want.Route ||
		got.Family != want.Family || got.Severity != want.Severity || got.IncidentID != want.IncidentID || got.State != want.State ||
		got.Reason != want.Reason || got.ImposedBy != want.ImposedBy || got.RevokedBy != want.RevokedBy || !revoked {
		t.Fatalf("restriction record differs: %+v, want %+v", got, want)
	}
}

func imposeCase(t *testing.T, h Harness) {
	ctx := context.Background()
	t.Run("creation", func(t *testing.T) {
		for _, tc := range []struct{ kind, subject string }{{enforce.KindSession, "visitor"}, {enforce.KindIP, address}} {
			k := newKit(t, h, nil)
			watch, cancel := context.WithCancel(ctx)
			defer cancel()
			signals, err := k.engines[1].Changes(watch, k.tenant, k.environment)
			if err != nil {
				t.Fatalf("change subscription could not be established: %v", err)
			}
			in := k.imposition(tc.kind, tc.subject, 10*time.Minute)
			got := k.imposed(in)
			await(t, signals, "manual restriction")
			want := enforce.Restriction{
				ID: in.ID, Kind: tc.kind, Subject: tc.subject, Tenant: k.tenant, Environment: k.environment, Host: host, Method: method, Route: route,
				Family: enforce.FamilyManual, Severity: "HIGH", StartsAt: k.clock.Now(), ExpiresAt: in.ExpiresAt, State: enforce.StateActive,
				Reason: "manual block", ImposedBy: "oncall",
			}
			identical(t, got, want)
			active := k.active()
			if len(active) != 1 {
				t.Fatalf("active restriction count %d", len(active))
			}
			identical(t, active[0], want)
			listed := k.restrictions()
			if len(listed) != 1 {
				t.Fatalf("record count %d", len(listed))
			}
			identical(t, listed[0], want)
			session, ip := tc.subject, ""
			if tc.kind == enforce.KindIP {
				session, ip = "", tc.subject
			}
			table := enforce.NewTable(active)
			if hit, ok := table.Match(host, method, route, session, ip, k.clock.Now()); !ok || hit.ID != in.ID || hit.ImposedBy != "oncall" {
				t.Fatalf("manual restriction did not match locally: %+v", hit)
			}
			if _, ok := table.Match(host, method, route, ip, session, k.clock.Now()); ok {
				t.Fatalf("manual restriction matched with the wrong kind")
			}
			if jobs := k.jobs(); len(jobs) != 0 {
				t.Fatalf("manual restriction scheduled a job: %+v", jobs)
			}
			manual := k.scope()
			manual.Family = enforce.FamilyManual
			k.wantCounts(k.scope(), tc.subject, tc.subject, 0, 0)
			k.wantCounts(manual, tc.subject, tc.subject, 0, 0)
		}
	})

	t.Run("repeat by ID", func(t *testing.T) {
		k := newKit(t, h, nil)
		in := k.imposition(enforce.KindSession, "visitor", 10*time.Minute)
		first := k.imposed(in)
		again, created := k.impose(in)
		if created {
			t.Fatalf("repeated request created a new restriction")
		}
		identical(t, again, first)
		k.clock.Advance(time.Minute)
		changed := in
		changed.Subject, changed.Kind, changed.Route = "other", enforce.KindIP, "/items"
		changed.ExpiresAt, changed.Reason, changed.Actor = k.clock.Now().Add(time.Hour), "another reason", "someone-else"
		other, created, err := k.engines[1].Impose(ctx, changed)
		if err != nil || created {
			t.Fatalf("a different request with the same ID was accepted: %+v %v %v", other, created, err)
		}
		identical(t, other, first)
		if active := k.active(); len(active) != 1 {
			t.Fatalf("repeat changed the record count: %+v", active)
		}
		identical(t, k.active()[0], first)

		k.clock.Set(first.ExpiresAt)
		expired := first
		expired.State = enforce.StateExpired
		for _, replay := range []enforce.Imposition{in, changed} {
			replay.ExpiresAt = in.ExpiresAt
			got, created, err := k.engines[0].Impose(ctx, replay)
			if err != nil || created {
				t.Fatalf("repeat after expiry: %+v %v %v", got, created, err)
			}
			identical(t, got, expired)
		}
		fresh := in
		fresh.ExpiresAt = k.clock.Now().Add(10 * time.Minute)
		got, created := k.impose(fresh)
		if created {
			t.Fatalf("expired ID was reused")
		}
		identical(t, got, expired)
		if active := k.active(); len(active) != 0 {
			t.Fatalf("repeat after expiry revived the restriction: %+v", active)
		}
		unknown := k.imposition(enforce.KindSession, "visitor", -time.Second)
		if _, _, err := k.engines[0].Impose(ctx, unknown); !errors.Is(err, enforce.ErrInvalid) {
			t.Fatalf("new request with a past expiry was accepted: %v", err)
		}

		second := k.imposition(enforce.KindSession, "visitor", 10*time.Minute)
		created2 := k.imposed(second)
		k.clock.Advance(time.Second)
		revoked, ok, err := k.engines[0].Revoke(ctx, k.tenant, k.environment, second.ID, "withdrawn", "supervisor")
		if err != nil || !ok {
			t.Fatalf("manual restriction could not be revoked: %v %v", ok, err)
		}
		k.clock.Advance(time.Second)
		for _, replay := range []enforce.Imposition{second, {
			Tenant: k.tenant, Environment: k.environment, Host: host, Method: method, Route: route, Kind: enforce.KindSession, Subject: "visitor",
			ID: second.ID, ExpiresAt: k.clock.Now().Add(time.Minute), Reason: "retry attempt", Actor: "oncall",
		}} {
			got, created := k.impose(replay)
			if created {
				t.Fatalf("revoked ID was reused")
			}
			identical(t, got, revoked)
			if got.State != enforce.StateRevoked || got.RevokedBy != "supervisor" || got.Reason != "withdrawn" || got.ImposedBy != "oncall" || !got.ExpiresAt.Equal(created2.ExpiresAt) {
				t.Fatalf("wrong revoked record: %+v", got)
			}
		}
		if active := k.active(); len(active) != 0 {
			t.Fatalf("repeat after revoke revived the restriction: %+v", active)
		}
		if listed := k.restrictions(); len(listed) != 2 {
			t.Fatalf("record count %d", len(listed))
		}

		for round := range 5 {
			race := newKit(t, h, nil)
			shared := race.imposition(enforce.KindIP, address, time.Minute)
			items := make([]enforce.Restriction, 20)
			made := make([]bool, 20)
			errs := make([]error, 20)
			var wg sync.WaitGroup
			for i := range 20 {
				wg.Go(func() {
					items[i], made[i], errs[i] = race.engines[i%2].Impose(ctx, shared)
				})
			}
			wg.Wait()
			wins := 0
			for i := range 20 {
				if errs[i] != nil {
					t.Fatalf("round %d: %v", round, errs[i])
				}
				if made[i] {
					wins++
				}
				identical(t, items[i], items[0])
			}
			if wins != 1 || items[0].ID != shared.ID || len(race.restrictions()) != 1 {
				t.Fatalf("round %d: the same ID was created %d times", round, wins)
			}
		}
	})

	t.Run("active restriction wins", func(t *testing.T) {
		guards := open("waf-a")
		k := newKit(t, h, nil)
		created := k.burst(5, "visitor", address, guards)[4].Created
		session := one(t, created, enforce.KindSession, "visitor")
		ip := one(t, created, enforce.KindIP, address)
		k.clock.Advance(time.Minute)
		for _, tc := range []struct {
			kind, subject string
			want          enforce.Restriction
		}{{enforce.KindSession, "visitor", session}, {enforce.KindIP, address, ip}} {
			got, made := k.impose(k.imposition(tc.kind, tc.subject, time.Hour))
			if made {
				t.Fatalf("a manual restriction was created while an automatic one was active: %+v", got)
			}
			identical(t, got, tc.want)
			if got.Family != "xss" || got.IncidentID == "" || got.ImposedBy != "" {
				t.Fatalf("returned record is not the automatic restriction: %+v", got)
			}
		}
		if listed := k.restrictions(); len(listed) != 2 {
			t.Fatalf("rejected manual restriction left a record: %+v", listed)
		}
		active := k.active()
		identical(t, one(t, active, enforce.KindSession, "visitor"), session)
		identical(t, one(t, active, enforce.KindIP, address), ip)

		m := newKit(t, h, nil)
		manualSession := m.imposed(m.imposition(enforce.KindSession, "visitor", 5*time.Minute))
		manualIP := m.imposed(m.imposition(enforce.KindIP, address, 5*time.Minute))
		m.clock.Advance(time.Second)
		for _, tc := range []struct {
			kind, subject string
			ttl           time.Duration
			want          enforce.Restriction
		}{
			{enforce.KindSession, "visitor", time.Hour, manualSession}, {enforce.KindSession, "visitor", time.Second, manualSession},
			{enforce.KindIP, address, time.Hour, manualIP}, {enforce.KindIP, address, time.Second, manualIP},
		} {
			got, made := m.impose(m.imposition(tc.kind, tc.subject, tc.ttl))
			if made {
				t.Fatalf("active manual restriction was extended or shortened: %+v", got)
			}
			identical(t, got, tc.want)
		}
		for i, verdict := range m.burst(6, "visitor", address, guards) {
			if len(verdict.Created) != 0 || len(verdict.Jobs) != 0 || verdict.SessionCount != i+1 || verdict.IPCount != i+1 {
				t.Fatalf("automatic restriction or job while a manual restriction was active: %+v", verdict)
			}
			if len(verdict.Active) != 2 {
				t.Fatalf("active restriction count %d", len(verdict.Active))
			}
			identical(t, one(t, verdict.Active, enforce.KindSession, "visitor"), manualSession)
			identical(t, one(t, verdict.Active, enforce.KindIP, address), manualIP)
		}
		if len(m.active()) != 2 || len(m.restrictions()) != 2 || len(m.jobs()) != 0 {
			t.Fatalf("records changed while a manual restriction was active")
		}
		m.clock.Set(manualSession.ExpiresAt)
		fresh := m.burst(5, "visitor", address, guards)
		for _, verdict := range fresh[:4] {
			if len(verdict.Created) != 0 || len(verdict.Active) != 0 {
				t.Fatalf("early restriction once the manual restriction ended: %+v", verdict)
			}
		}
		if len(fresh[4].Created) != 2 || len(fresh[4].Jobs) != 1 {
			t.Fatalf("no automatic restriction was created once the manual restriction ended: %+v", fresh[4])
		}
		auto := one(t, fresh[4].Created, enforce.KindSession, "visitor")
		if auto.Reason != "" || auto.ImposedBy != "" || auto.Family != "xss" {
			t.Fatalf("automatic restriction inherited fields from the manual restriction: %+v", auto)
		}
		next := m.counted(m.event("visitor", address), guards)
		identical(t, one(t, next.Active, enforce.KindSession, "visitor"), auto)
		identical(t, one(t, next.Active, enforce.KindIP, address), one(t, fresh[4].Created, enforce.KindIP, address))
		held, made := m.impose(m.imposition(enforce.KindSession, "visitor", time.Minute))
		if made {
			t.Fatalf("a manual restriction was created while an automatic one was active")
		}
		identical(t, held, auto)
	})

	t.Run("concurrent", func(t *testing.T) {
		for round := range 10 {
			k := newKit(t, h, nil)
			kind, subject := enforce.KindSession, "visitor"
			if round%2 == 1 {
				kind, subject = enforce.KindIP, address
			}
			requests := make([]enforce.Imposition, 20)
			for i := range requests {
				requests[i] = k.imposition(kind, subject, time.Duration(i+1)*time.Minute)
			}
			items := make([]enforce.Restriction, len(requests))
			made := make([]bool, len(requests))
			errs := make([]error, len(requests))
			gate := make(chan struct{})
			var wg sync.WaitGroup
			for i := range requests {
				wg.Go(func() {
					<-gate
					items[i], made[i], errs[i] = k.engines[i%2].Impose(ctx, requests[i])
				})
			}
			close(gate)
			wg.Wait()
			winner := -1
			for i := range requests {
				if errs[i] != nil {
					t.Fatalf("round %d: %v", round, errs[i])
				}
				if made[i] {
					if winner >= 0 {
						t.Fatalf("round %d: more than one manual restriction was created", round)
					}
					winner = i
				}
			}
			if winner < 0 || items[winner].ID != requests[winner].ID || !items[winner].ExpiresAt.Equal(requests[winner].ExpiresAt) {
				t.Fatalf("round %d: no winner or a wrong one", round)
			}
			for i := range requests {
				identical(t, items[i], items[winner])
			}
			active := k.active()
			if len(active) != 1 || len(k.restrictions()) != 1 {
				t.Fatalf("round %d: %d active restrictions", round, len(active))
			}
			identical(t, active[0], items[winner])
		}
	})

	t.Run("expiry boundary", func(t *testing.T) {
		k := newKit(t, h, nil)
		first := k.imposed(k.imposition(enforce.KindIP, address, 10*time.Minute))
		k.clock.Set(first.ExpiresAt.Add(-time.Millisecond))
		active := k.active()
		if len(active) != 1 {
			t.Fatalf("not active before expiry")
		}
		table := enforce.NewTable(active)
		if _, ok := table.Match(host, method, route, "", address, k.clock.Now()); !ok {
			t.Fatalf("no match one millisecond before expiry")
		}
		if _, ok := table.Match(host, method, route, "", address, first.ExpiresAt); ok {
			t.Fatalf("matched at the expiry instant")
		}
		if got, made := k.impose(k.imposition(enforce.KindIP, address, time.Minute)); made || got.ID != first.ID {
			t.Fatalf("second manual restriction before expiry: %+v", got)
		}
		k.clock.Set(first.ExpiresAt)
		if active := k.active(); len(active) != 0 {
			t.Fatalf("active at the expiry instant: %+v", active)
		}
		if listed := k.restrictions(); len(listed) != 1 || listed[0].State != enforce.StateExpired {
			t.Fatalf("wrong state at the expiry instant: %+v", listed)
		}
		second := k.imposed(k.imposition(enforce.KindIP, address, time.Minute))
		if second.ID == first.ID || !second.StartsAt.Equal(first.ExpiresAt) {
			t.Fatalf("wrong new manual restriction after expiry: %+v", second)
		}
		now := k.clock.Now()
		for _, tc := range []struct {
			name  string
			at    time.Time
			valid bool
		}{
			{"exactly one hour", now.Add(enforce.MaxImposition), true},
			{"one millisecond over one hour", now.Add(enforce.MaxImposition + time.Millisecond), false},
			{"one millisecond ahead", now.Add(time.Millisecond), true},
			{"current instant", now, false},
			{"past", now.Add(-time.Second), false},
			{"zero time", time.Time{}, false},
		} {
			in := k.imposition(enforce.KindSession, "limit-"+tc.name, time.Minute)
			in.ExpiresAt = tc.at
			got, made, err := k.engines[0].Impose(ctx, in)
			if tc.valid && (err != nil || !made || !got.ExpiresAt.Equal(tc.at)) {
				t.Fatalf("%s was rejected: %+v %v %v", tc.name, got, made, err)
			}
			if !tc.valid && (!errors.Is(err, enforce.ErrInvalid) || made) {
				t.Fatalf("%s was accepted: %+v %v %v", tc.name, got, made, err)
			}
		}
		if listed := k.restrictions(); len(listed) != 4 {
			t.Fatalf("invalid expiries left records: %d", len(listed))
		}
	})

	t.Run("revoke", func(t *testing.T) {
		k := newKit(t, h, nil)
		watch, cancel := context.WithCancel(ctx)
		defer cancel()
		signals, err := k.engines[1].Changes(watch, k.tenant, k.environment)
		if err != nil {
			t.Fatalf("change subscription could not be established: %v", err)
		}
		first := k.imposed(k.imposition(enforce.KindSession, "visitor", 30*time.Minute))
		await(t, signals, "manual restriction")
		keep := k.imposed(k.imposition(enforce.KindIP, address, 30*time.Minute))
		await(t, signals, "second manual restriction")
		if got, made := k.impose(k.imposition(enforce.KindSession, "visitor", time.Minute)); made || got.ID != first.ID {
			t.Fatalf("a second one was created while a manual restriction was active")
		}
		select {
		case <-signals:
			t.Fatalf("rejected manual restriction published a signal")
		case <-time.After(50 * time.Millisecond):
		}
		k.clock.Advance(time.Minute)
		revoked, changed, err := k.engines[0].Revoke(ctx, k.tenant, k.environment, first.ID, "wrong person", "supervisor")
		if err != nil || !changed {
			t.Fatalf("manual restriction could not be revoked: %v %v", changed, err)
		}
		await(t, signals, "manual restriction revoke")
		if revoked.State != enforce.StateRevoked || revoked.RevokedBy != "supervisor" || revoked.Reason != "wrong person" || revoked.ImposedBy != "oncall" ||
			revoked.RevokedAt == nil || !revoked.RevokedAt.Equal(k.clock.Now()) || !revoked.ExpiresAt.Equal(first.ExpiresAt) || revoked.Family != enforce.FamilyManual {
			t.Fatalf("wrong revoked manual restriction: %+v", revoked)
		}
		active := k.active()
		if len(active) != 1 {
			t.Fatalf("active restriction count after revoke is %d", len(active))
		}
		identical(t, active[0], keep)
		if _, ok := enforce.NewTable(active).Match(host, method, route, "visitor", "", k.clock.Now()); ok {
			t.Fatalf("revoked manual restriction matched")
		}
		identical(t, one(t, k.restrictions(), enforce.KindSession, "visitor"), revoked)
		if _, changed, err := k.engines[1].Revoke(ctx, k.tenant, k.environment, first.ID, "again", "supervisor"); err != nil || changed {
			t.Fatalf("second revoke was accepted: %v %v", changed, err)
		}
		second := k.imposed(k.imposition(enforce.KindSession, "visitor", time.Minute))
		await(t, signals, "manual restriction after revoke")
		if second.ID == first.ID || !second.StartsAt.Equal(k.clock.Now()) {
			t.Fatalf("wrong manual restriction after revoke: %+v", second)
		}

		f := newKit(t, h, nil)
		none := enforce.Guards{}
		manual := f.imposed(f.imposition(enforce.KindSession, "visitor", time.Minute))
		f.burst(4, "visitor", "", none)
		f.clock.Set(manual.ExpiresAt)
		verdict := f.counted(f.event("visitor", ""), none)
		if auto := one(t, verdict.Created, enforce.KindSession, "visitor"); auto.ID == manual.ID || verdict.SessionCount != 5 {
			t.Fatalf("manual restriction affected the counter floor: %+v", verdict)
		}
	})

	t.Run("validation", func(t *testing.T) {
		k := newKit(t, h, nil)
		long := strings.Repeat("a", enforce.MaxField+1)
		cases := []struct {
			name   string
			change func(in *enforce.Imposition)
		}{
			{"empty tenant", func(in *enforce.Imposition) { in.Tenant = "" }},
			{"empty environment", func(in *enforce.Imposition) { in.Environment = "" }},
			{"empty host", func(in *enforce.Imposition) { in.Host = "" }},
			{"empty method", func(in *enforce.Imposition) { in.Method = "" }},
			{"empty route", func(in *enforce.Imposition) { in.Route = "" }},
			{"long route", func(in *enforce.Imposition) { in.Route = long }},
			{"host with control character", func(in *enforce.Imposition) { in.Host = "shop\n.example.com" }},
			{"empty kind", func(in *enforce.Imposition) { in.Kind = "" }},
			{"unknown kind", func(in *enforce.Imposition) { in.Kind = "device" }},
			{"uppercase kind", func(in *enforce.Imposition) { in.Kind = "IP" }},
			{"empty subject", func(in *enforce.Imposition) { in.Subject = "" }},
			{"long subject", func(in *enforce.Imposition) { in.Subject = long }},
			{"subject with control character", func(in *enforce.Imposition) { in.Subject = "visi\x00tor" }},
			{"empty id", func(in *enforce.Imposition) { in.ID = "" }},
			{"id without prefix", func(in *enforce.Imposition) { in.ID = "manual_000000000001" }},
			{"id with wrong prefix", func(in *enforce.Imposition) { in.ID = "job_manual_00000001" }},
			{"short id", func(in *enforce.Imposition) { in.ID = "rst_" + strings.Repeat("a", 11) }},
			{"long id", func(in *enforce.Imposition) { in.ID = "rst_" + strings.Repeat("a", 77) }},
			{"id with space", func(in *enforce.Imposition) { in.ID = "rst_manual 0000001" }},
			{"id with dot", func(in *enforce.Imposition) { in.ID = "rst_manual.0000001" }},
			{"id with non-ASCII letter", func(in *enforce.Imposition) { in.ID = "rst_manuél_0000001" }},
			{"id with line break", func(in *enforce.Imposition) { in.ID = "rst_manual_000001\n" }},
			{"short reason", func(in *enforce.Imposition) { in.Reason = "café" }},
			{"empty reason", func(in *enforce.Imposition) { in.Reason = "" }},
			{"long reason", func(in *enforce.Imposition) { in.Reason = strings.Repeat("é", enforce.MaxReason+1) }},
			{"reason with line break", func(in *enforce.Imposition) { in.Reason = "two\nlines" }},
			{"long actor", func(in *enforce.Imposition) { in.Actor = strings.Repeat("a", enforce.MaxActor+1) }},
			{"actor with control character", func(in *enforce.Imposition) { in.Actor = "on\tcall" }},
			{"past expiry", func(in *enforce.Imposition) { in.ExpiresAt = k.clock.Now().Add(-time.Minute) }},
			{"distant expiry", func(in *enforce.Imposition) { in.ExpiresAt = k.clock.Now().Add(2 * time.Hour) }},
		}
		for _, tc := range cases {
			in := k.imposition(enforce.KindSession, "visitor", time.Minute)
			tc.change(&in)
			got, made, err := k.engines[0].Impose(ctx, in)
			if !errors.Is(err, enforce.ErrInvalid) || made || got.ID != "" {
				t.Fatalf("%s was accepted: %+v %v %v", tc.name, got, made, err)
			}
		}
		if len(k.restrictions()) != 0 || len(k.active()) != 0 {
			t.Fatalf("invalid requests left records")
		}
		edges := []func(in *enforce.Imposition){
			func(in *enforce.Imposition) { in.ID = "rst_" + strings.Repeat("a", 12) },
			func(in *enforce.Imposition) { in.ID = "rst_" + strings.Repeat("Z", 74) + "_-" },
			func(in *enforce.Imposition) { in.Reason = "naïve" },
			func(in *enforce.Imposition) { in.Reason = strings.Repeat("é", enforce.MaxReason) },
			func(in *enforce.Imposition) { in.Actor = strings.Repeat("é", enforce.MaxActor) },
			func(in *enforce.Imposition) { in.Actor = "" },
			func(in *enforce.Imposition) { in.Subject = strings.Repeat("s", enforce.MaxField) },
			func(in *enforce.Imposition) { in.Subject, in.Route = "a|b%7C{c}/d e", "/a|b" },
		}
		for i, change := range edges {
			in := k.imposition(enforce.KindSession, fmt.Sprintf("limit-%d", i), time.Minute)
			change(&in)
			got := k.imposed(in)
			if got.ID != in.ID || got.Reason != in.Reason || got.ImposedBy != in.Actor || got.Subject != in.Subject || got.Route != in.Route {
				t.Fatalf("boundary value %d was corrupted: %+v", i, got)
			}
			identical(t, one(t, k.restrictions(), enforce.KindSession, in.Subject), got)
		}
	})

	t.Run("isolation", func(t *testing.T) {
		cases := []struct {
			name   string
			space  bool
			change func(in *enforce.Imposition)
		}{
			{"tenant", true, func(in *enforce.Imposition) { in.Tenant = h.Unique("other") }},
			{"environment", true, func(in *enforce.Imposition) { in.Environment = h.Unique("other") }},
			{"host", false, func(in *enforce.Imposition) { in.Host = "api.example.com" }},
			{"method", false, func(in *enforce.Imposition) { in.Method = "POST" }},
			{"route", false, func(in *enforce.Imposition) { in.Route = "/items" }},
			{"subject", false, func(in *enforce.Imposition) { in.Subject = "other" }},
			{"kind", false, func(in *enforce.Imposition) { in.Kind = enforce.KindIP }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				k := newKit(t, h, nil)
				base := k.imposition(enforce.KindSession, "visitor", 10*time.Minute)
				first := k.imposed(base)
				other := base
				tc.change(&other)
				now := k.clock.Now()
				lookup := func(in enforce.Imposition) (enforce.Restriction, bool) {
					session, ip := in.Subject, ""
					if in.Kind == enforce.KindIP {
						session, ip = "", in.Subject
					}
					return enforce.NewTable(k.activeIn(in.Tenant, in.Environment)).Match(in.Host, in.Method, in.Route, session, ip, now)
				}
				if _, ok := lookup(other); ok {
					t.Fatalf("manual restriction leaked into another scope")
				}
				if !tc.space {
					got, made := k.impose(other)
					if made {
						t.Fatalf("the same ID was used a second time in the same environment")
					}
					identical(t, got, first)
					other.ID = base.ID + "_b"
				}
				other.ExpiresAt = now.Add(time.Minute)
				second := k.imposed(other)
				if second.Tenant != other.Tenant || second.Environment != other.Environment || second.Host != other.Host || second.Method != other.Method ||
					second.Route != other.Route || second.Subject != other.Subject || second.Kind != other.Kind || !second.ExpiresAt.Equal(other.ExpiresAt) {
					t.Fatalf("wrong manual restriction for the other scope: %+v", second)
				}
				if hit, ok := lookup(other); !ok || hit.ID != second.ID {
					t.Fatalf("the other scope's manual restriction did not match")
				}
				if hit, ok := lookup(base); !ok || hit.ID != first.ID || !hit.ExpiresAt.Equal(first.ExpiresAt) {
					t.Fatalf("first manual restriction changed: %+v", hit)
				}
				if _, changed, err := k.engines[0].Revoke(ctx, other.Tenant, other.Environment, second.ID, "cleanup", "supervisor"); err != nil || !changed {
					t.Fatalf("the other scope's restriction could not be revoked: %v %v", changed, err)
				}
				if _, ok := lookup(other); ok {
					t.Fatalf("revoked restriction matched")
				}
				identical(t, one(t, k.active(), enforce.KindSession, "visitor"), first)
			})
		}
	})
}
