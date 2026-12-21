package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/ai"
	"wafcore/internal/aisample"
	"wafcore/internal/control/core"
	"wafcore/tests/cmd/aisim/sim"
)

func (l *linked) remove(org, path string) reply {
	return l.web.send(http.MethodDelete, at(org, path), org, core.RoleOwner, "")
}

func (l *linked) declared(org string) Settings {
	l.t.Helper()
	settings, err := l.store.Settings(context.Background(), org)
	if err != nil {
		l.t.Fatal(err)
	}
	return settings
}

func (l *linked) calls(end *endpoint) int {
	return end.sim.State(0).Calls[sim.EndpointCompatible]
}

func customRow(f *fixture, org, address string) Connection {
	f.t.Helper()
	saved, err := f.store.SaveConnection(context.Background(), org, ProviderCompatible, func(current Connection, _ bool) (Connection, AuditEntry, error) {
		current.Address, current.DecisionModel, current.DraftModel, current.UpdatedAt = address, "judge-small", "judge-small", f.base
		return current, AuditEntry{}, nil
	})
	if err != nil {
		f.t.Fatalf("connection could not be stored: %v", err)
	}
	return saved
}

func suiteConnectionIdentity(t *testing.T, f *fixture) {
	ctx := context.Background()
	first := customRow(f, f.orgA, "https://models.example.net/v1")
	if first.Incarnation <= 0 || first.Revision != 1 {
		t.Fatalf("a stored connection needs an identity of its own: %+v", first)
	}
	if read, found, err := f.store.Connection(ctx, f.orgA, ProviderCompatible); err != nil || !found || read.Incarnation != first.Incarnation {
		t.Fatalf("the identity must be read back with the row: %+v %v %v", read, found, err)
	}
	second := customRow(f, f.orgA, "https://models.example.net/v2")
	if second.Incarnation != first.Incarnation || second.Revision != 2 {
		t.Fatalf("a change keeps the identity and counts the revision: %+v", second)
	}
	other := customRow(f, f.orgB, "https://models.example.net/v1")
	if other.Incarnation == first.Incarnation || other.Incarnation <= 0 {
		t.Fatalf("two organisations share an identity: %+v %+v", first, other)
	}
	if removed, err := f.store.DeleteConnection(ctx, f.orgA, ProviderCompatible, AuditEntry{}); err != nil || !removed {
		t.Fatalf("removal: %v %v", removed, err)
	}
	fresh := customRow(f, f.orgA, "https://elsewhere.example.net/v1")
	if fresh.Revision != 1 || fresh.Incarnation <= second.Incarnation || fresh.Incarnation == other.Incarnation {
		t.Fatalf("a connection stored again must never repeat the identity of the removed one: removed %+v, stored again %+v", second, fresh)
	}
	listed, err := f.store.Connections(ctx, f.orgA)
	if err != nil || len(listed) != 1 || listed[0].Incarnation != fresh.Incarnation {
		t.Fatalf("the list must carry the identity: %+v %v", listed, err)
	}
}

func TestMemoryConnectionIdentityNeverRepeats(t *testing.T) {
	suiteConnectionIdentity(t, memoryFixture(t))
}

func TestPostgresConnectionIdentityNeverRepeats(t *testing.T) {
	suiteConnectionIdentity(t, postgresFixture(t))
}

func TestReplicaNeverServesARecreatedConnectionWithTheClientOfTheRemovedOne(t *testing.T) {
	retired, current := newEndpoint(t, keyOf("s")), newEndpoint(t, keyOf("t"))
	first := newLinked(t, []*endpoint{retired, current}, true)
	second := newLinked(t, []*endpoint{retired, current}, true, func(deps *Deps) { deps.Store = first.store })
	first.link(t, orgA, retired)
	for name, replica := range map[string]*linked{"first": first, "second": second} {
		if result := replica.probe(orgA).tested(t); result.Outcome != "ok" {
			t.Fatalf("the %s replica could not reach the endpoint: %+v", name, result)
		}
	}
	if got := first.remove(orgA, "/connections/"+ProviderCompatible); got.status != http.StatusOK {
		t.Fatalf("removal: %d %s", got.status, got.body)
	}
	if got := first.save(orgA, ProviderCompatible, map[string]string{"address": current.base, "decision_model": sim.ModelCompatible, "api_key": current.key}); got.view(t).Revision != 1 {
		t.Fatalf("the connection stored again: %s", got.body)
	}
	first.put(orgA, SettingsInput{PrivacyConfirmed: ptr(true)})
	before := first.calls(retired)
	result := second.probe(orgA).tested(t)
	if result.Outcome != "ok" || first.calls(retired) != before || first.calls(current) != 1 {
		t.Fatalf("a replica that cached the removed connection kept calling it: outcome %s, calls to the removed endpoint %d (before %d), calls to the new one %d",
			result.Outcome, first.calls(retired), before, first.calls(current))
	}
	if _, keys := second.built(orgA); len(keys) != 2 || keys[1] != current.key {
		t.Fatalf("the replica must build a client with the new key: %d clients built", len(keys))
	}
	if state := retired.sim.State(-1); state.KeyLeaks != 0 {
		t.Fatalf("simulator state of the removed endpoint: %+v", state)
	}
}

type lateReader struct {
	Store
	mu   sync.Mutex
	late *Connection
}

func (s *lateReader) Connection(ctx context.Context, org, kind string) (Connection, bool, error) {
	s.mu.Lock()
	late := s.late
	s.late = nil
	s.mu.Unlock()
	if late != nil {
		return *late, true, nil
	}
	return s.Store.Connection(ctx, org, kind)
}

func (s *lateReader) answerOnce(row Connection) {
	s.mu.Lock()
	s.late = &row
	s.mu.Unlock()
}

func TestLateReaderOfARemovedConnectionNeverReplacesTheClientOfTheNewOne(t *testing.T) {
	var mu sync.Mutex
	made, closed := []string{}, []string{}
	reader := &lateReader{}
	h := newHarness(t, func(deps *Deps) {
		reader.Store = deps.Store
		deps.Store, deps.SealKey = reader, bytes.Repeat([]byte{7}, 32)
		deps.Connect = func(spec ConnectionSpec) (Connected, error) {
			mu.Lock()
			defer mu.Unlock()
			made = append(made, spec.Address)
			fake := &fakeExternal{classifier: &fakeClassifier{fallback: scored(ProviderCompatible, "judge-small", 0.1, 0)}, estimate: estimateNano}
			return Connected{External: fake, Close: func() {
				mu.Lock()
				closed = append(closed, spec.Address)
				mu.Unlock()
			}}, nil
		}
	})
	ctx := context.Background()
	f := &fixture{t: t, store: h.store, base: h.clock.Now()}
	const removedAddress, storedAddress = "https://removed.example.net/v1", "https://stored.example.net/v1"
	customRow(f, orgA, "https://removed.example.net/v0")
	removed := customRow(f, orgA, removedAddress)
	if _, err := h.svc.resolve(ctx, orgA, ProviderCompatible); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.DeleteConnection(ctx, orgA, ProviderCompatible, AuditEntry{}); err != nil {
		t.Fatal(err)
	}
	customRow(f, orgA, storedAddress)
	current, err := h.svc.resolve(ctx, orgA, ProviderCompatible)
	if err != nil || !current.usable() {
		t.Fatalf("the stored connection could not be resolved: %v", err)
	}
	reader.answerOnce(removed)
	late, err := h.svc.resolve(ctx, orgA, ProviderCompatible)
	if err != nil {
		t.Fatal(err)
	}
	again, err := h.svc.resolve(ctx, orgA, ProviderCompatible)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, address := range closed {
		if address == storedAddress {
			t.Fatalf("a reader that still held the removed row replaced the client of the stored connection: built %v, closed %v", made, closed)
		}
	}
	built := 0
	for _, address := range made {
		if address == storedAddress {
			built++
		}
	}
	if late != current || again != current || built != 1 {
		t.Fatalf("the client of the stored connection must stay in place: built %v, closed %v", made, closed)
	}
}

func suiteFairClaim(t *testing.T, f *fixture) {
	ctx := context.Background()
	a1, a2, a3, b1, b2 := f.sample(), f.sample(), f.sample(), f.sample(), f.sample()
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base, a1)
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base.Add(time.Second), a2)
	f.enqueue(f.orgA, f.siteA, f.agentA, f.base.Add(2*time.Second), a3)
	f.enqueue(f.orgB, f.siteB, f.agentB, f.base.Add(3*time.Second), b1)
	now := f.base.Add(10 * time.Second)
	if first := f.claim(now, time.Minute); first == nil || first.ID != a1.ID {
		t.Fatalf("with no lease anywhere the oldest sample goes first: %+v", first)
	}
	if second := f.claim(now, time.Minute); second == nil || second.ID != b1.ID || second.Org != f.orgB {
		t.Fatalf("an organisation that already holds a lease must wait while another organisation has a sample ready: %+v", second)
	}
	if third := f.claim(now, time.Minute); third == nil || third.ID != a2.ID {
		t.Fatalf("with one lease each the oldest sample goes first again: %+v", third)
	}
	if err := f.store.Finish(ctx, f.orgB, b1.ID, Outcome{State: StateFailed, ErrorClass: "internal", FinishedAt: now}); err != nil {
		t.Fatalf("finish failed: %v", err)
	}
	f.enqueue(f.orgB, f.siteB, f.agentB, f.base.Add(4*time.Second), b2)
	skipped, err := f.store.Claim(ctx, now, time.Minute, []string{f.orgB})
	if err != nil || skipped == nil || skipped.ID != a3.ID {
		t.Fatalf("an organisation on the skip list must be passed over: %+v %v", skipped, err)
	}
	if none, err := f.store.Claim(ctx, now, time.Minute, []string{f.orgA, f.orgB}); err != nil || none != nil {
		t.Fatalf("a sample of a skipped organisation was claimed: %+v %v", none, err)
	}
	if fourth := f.claim(now, time.Minute); fourth == nil || fourth.ID != b2.ID {
		t.Fatalf("the skip list holds for one claim only: %+v", fourth)
	}
	if none := f.claim(now, time.Minute); none != nil {
		t.Fatalf("a leased sample was claimed again: %+v", none)
	}
	lapsed := now.Add(2 * time.Minute)
	if again := f.claim(lapsed, time.Minute); again == nil || again.ID != a1.ID || again.Attempts != 2 {
		t.Fatalf("a lease that ran out no longer counts against its organisation: %+v", again)
	}
	if next := f.claim(lapsed, time.Minute); next == nil || next.ID != b2.ID {
		t.Fatalf("after the first organisation took a lease the other one is served: %+v", next)
	}
	for _, id := range []string{a1.ID, a2.ID, a3.ID} {
		if err := f.store.Finish(ctx, f.orgA, id, Outcome{State: StateFailed, ErrorClass: "internal", FinishedAt: lapsed}); err != nil {
			t.Fatalf("finish failed: %v", err)
		}
	}
	if err := f.store.Finish(ctx, f.orgB, b2.ID, Outcome{State: StateFailed, ErrorClass: "internal", FinishedAt: lapsed}); err != nil {
		t.Fatalf("finish failed: %v", err)
	}
}

func suiteOneWorkerTakesTurns(t *testing.T, f *fixture) {
	ctx := context.Background()
	backlog := []aisample.Sample{f.sample(), f.sample(), f.sample()}
	late := []aisample.Sample{f.sample(), f.sample()}
	for index, sample := range backlog {
		f.enqueue(f.orgA, f.siteA, f.agentA, f.base.Add(time.Duration(index)*time.Second), sample)
	}
	for index, sample := range late {
		f.enqueue(f.orgB, f.siteB, f.agentB, f.base.Add(time.Duration(10+index)*time.Second), sample)
	}
	now := f.base.Add(time.Minute)
	for step, want := range []string{backlog[0].ID, late[0].ID, backlog[1].ID, late[1].ID, backlog[2].ID} {
		job := f.claim(now, time.Minute)
		if job == nil || job.ID != want {
			t.Fatalf("step %d: a single worker must serve the organisations in turn, also when one of them has the older backlog: %+v", step, job)
		}
		if err := f.store.Finish(ctx, job.Org, job.ID, Outcome{State: StateFailed, ErrorClass: "internal", FinishedAt: now}); err != nil {
			t.Fatalf("finish failed: %v", err)
		}
	}
}

func TestMemoryOneWorkerTakesTurnsBetweenOrganisations(t *testing.T) {
	suiteOneWorkerTakesTurns(t, memoryFixture(t))
}

func TestPostgresOneWorkerTakesTurnsBetweenOrganisations(t *testing.T) {
	suiteOneWorkerTakesTurns(t, postgresFixture(t))
}

func TestMemoryClaimIsFairBetweenOrganisations(t *testing.T) {
	suiteFairClaim(t, memoryFixture(t))
}

func TestPostgresClaimIsFairBetweenOrganisations(t *testing.T) {
	suiteFairClaim(t, postgresFixture(t))
}

func TestSlowEndpointOfOneOrganisationDoesNotHoldBackAnother(t *testing.T) {
	h := newHarness(t)
	h.put(orgA, celerisOn("5.00"))
	h.put(orgB, localOn())
	entered, release := make(chan struct{}, 8), make(chan struct{})
	h.external.classifier.always(func(ctx context.Context, req ai.ClassifyRequest) (ai.Classification, error) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return ai.Classification{}, ctx.Err()
		}
		return scored(ProviderCeleris, decisionModel, 0.1, 600_000)(ctx, req)
	})
	h.accept(orgA, siteA, h.sample(), h.sample(), h.sample(), h.sample())
	h.clock.Advance(time.Second)
	h.accept(orgB, siteB, h.sample())
	ctx := context.Background()
	var workers sync.WaitGroup
	work := func() {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if _, err := h.svc.ProcessNext(ctx); err != nil {
				t.Errorf("worker step failed: %v", err)
			}
		}()
	}
	defer workers.Wait()
	defer close(release)
	work()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first worker never reached the slow endpoint")
	}
	work()
	deadline := time.Now().Add(2 * time.Second)
	for h.states(orgB)[StateReviewed] != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if reviewed, slow := h.states(orgB)[StateReviewed], h.external.classifier.count(); reviewed != 1 || slow != 1 {
		t.Fatalf("while the endpoint of one organisation was still answering, the sample of the other one must be reviewed by the free worker: reviewed %d, workers held by the slow endpoint %d", reviewed, slow)
	}
	if states := h.states(orgA); states[StateReviewing] != 1 || states[StateQueued] != 3 {
		t.Fatalf("the slow organisation should hold exactly one worker: %v", states)
	}
}

func TestWorkerGivesTheSampleBackBeforeItWaitsForTheCallRate(t *testing.T) {
	h := newHarness(t)
	slow := celerisOn("5.00")
	slow.Limits = &Limits{TimeoutSeconds: 5, CallsPerMinute: 10, IntakePerMinute: 600, Queue: 64}
	h.put(orgA, slow)
	h.put(orgB, localOn())
	h.accept(orgA, siteA, h.sample(), h.sample(), h.sample())
	h.clock.Advance(time.Second)
	arrived := h.clock.Now()
	h.accept(orgB, siteB, h.sample())
	waits, leased, claims := 0, 0, 0
	h.clock.onSleep = func() {
		waits++
		for _, org := range []string{orgA, orgB} {
			for _, review := range h.reviews(org) {
				if review.State == StateReviewing {
					leased++
				}
				claims = max(claims, review.Attempts)
			}
		}
	}
	if handled := h.drain(); handled != 4 {
		t.Fatalf("every sample should be handled in the end: %d", handled)
	}
	if waits == 0 || leased != 0 {
		t.Fatalf("a worker waited for the call rate while it held a claim: %d waits, %d claims held while waiting", waits, leased)
	}
	if claims > 1 {
		t.Fatalf("a sample that only waited for the call rate used up %d claims", claims)
	}
	other := h.reviews(orgB)
	if len(other) != 1 || other[0].State != StateReviewed || !other[0].FinishedAt.Equal(arrived) {
		t.Fatalf("the organisation without a rate problem waited %s behind the call rate of another: %+v", other[0].FinishedAt.Sub(arrived), other)
	}
	if states := h.states(orgA); states[StateReviewed] != 3 || h.external.classifier.count() != 3 {
		t.Fatalf("the throttled organisation should be served at its own rate: %v, calls %d", states, h.external.classifier.count())
	}
	if slept := h.clock.Slept(); slept < 12*time.Second || slept > 13*time.Second {
		t.Fatalf("three calls at ten a minute need two waits of six seconds: %s", slept)
	}
	if state := h.status(orgA); state.PausedUntil != nil || state.Connection != ConnectionReady || state.LastErrorClass != nil {
		t.Fatalf("the own call rate must not be shown as a provider fault: %+v", state)
	}
}

func TestInflatedUsageOfAnEndpointBooksAtMostTheReservation(t *testing.T) {
	end := newEndpoint(t, keyOf("u"))
	l := newLinked(t, []*endpoint{end}, true)
	ctx := context.Background()
	l.link(t, orgA, end, "input_price", "1", "output_price", "1")
	huge := int64(sim.MaxTokenOverride)
	if err := end.sim.Usage(sim.EndpointCompatible, sim.TokenOverride{InputTokens: &huge}); err != nil {
		t.Fatal(err)
	}
	sample := l.sample()
	req, err := l.svc.request(sample, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.svc.resolve(ctx, orgA, ProviderCompatible)
	if err != nil || !b.usable() {
		t.Fatalf("connection could not be resolved: %v", err)
	}
	estimate, err := b.external.EstimateClassify(req)
	if err != nil || estimate <= 0 || estimate >= 1_000_000_000 {
		t.Fatalf("reservation of one call: %d %v", estimate, err)
	}
	l.accept(orgA, siteA, sample)
	l.drain()
	now := l.clock.Now()
	budget, err := l.store.Budget(ctx, orgA, monthKey(now), now)
	if err != nil {
		t.Fatal(err)
	}
	if stored := l.reviews(orgA)[0]; stored.State != StateFailed || stored.ErrorClass != "invalid_response" || stored.CostNanoUSD != 0 || stored.InputTokens != 0 || len(stored.Scores) != 0 {
		t.Fatalf("usage that the call could not have caused must fail the review and must not be recorded: %+v", stored)
	}
	if budget.SpentNanoUSD != 0 || budget.UnreconciledNanoUSD != estimate || budget.ReservedNanoUSD != 0 {
		t.Fatalf("one answer may book at most the reservation of its call (%d): %+v", estimate, budget)
	}
	if err := end.sim.Usage(sim.EndpointCompatible, sim.TokenOverride{}); err != nil {
		t.Fatal(err)
	}
	l.accept(orgA, siteA, l.sample())
	l.drain()
	if next := l.reviews(orgA)[0]; next.State != StateReviewed || next.CostNanoUSD <= 0 || next.CostNanoUSD > estimate {
		t.Fatalf("after one inflated answer the monthly cap must still leave room for honest calls: %+v", next)
	}
}

func TestEveryExternalSelectionNeedsItsOwnDeclaration(t *testing.T) {
	end := newEndpoint(t, keyOf("v"))
	l := newLinked(t, []*endpoint{end}, true)
	ctx := context.Background()
	owner := member(orgA, core.RoleOwner)
	l.put(orgA, celerisOn("5.00"))
	if got := l.save(orgA, ProviderCompatible, map[string]string{"address": end.base, "decision_model": sim.ModelCompatible, "api_key": end.key}); got.status != http.StatusOK {
		t.Fatal(string(got.body))
	}
	if view := l.put(orgA, SettingsInput{Provider: ptr(ProviderLocal)}); view.Provider != ProviderLocal || !view.PrivacyConfirmed {
		t.Fatalf("back to the local provider: %+v", view)
	}
	_, err := l.svc.UpdateSettings(ctx, owner, SettingsInput{Provider: ptr(ProviderCompatible), Acknowledgement: ptr(ExternalAcknowledgement)})
	wantCode(t, err, "PRIVACY_CONFIRMATION_REQUIRED")
	_, err = l.svc.UpdateSettings(ctx, owner, SettingsInput{Provider: ptr(ProviderCeleris), Acknowledgement: ptr(ExternalAcknowledgement)})
	wantCode(t, err, "PRIVACY_CONFIRMATION_REQUIRED")
	if stored := l.declared(orgA); stored.Provider != ProviderLocal {
		t.Fatalf("a refused selection changed the provider: %+v", stored)
	}
	before := l.declared(orgA).PrivacyConfirmedAt
	l.clock.Advance(time.Hour)
	after := l.put(orgA, SettingsInput{Provider: ptr(ProviderCompatible), Acknowledgement: ptr(ExternalAcknowledgement), PrivacyConfirmed: ptr(true)})
	if after.Provider != ProviderCompatible || !after.PrivacyConfirmed || !l.declared(orgA).PrivacyConfirmedAt.After(before) {
		t.Fatalf("the declaration given with the selection must be stamped for it: %+v", after)
	}
}

func TestDeclarationIsWithdrawnWhenTheReceiverOfACustomEndpointChanges(t *testing.T) {
	first, second := newEndpoint(t, keyOf("w")), newEndpoint(t, keyOf("x"))
	l := newLinked(t, []*endpoint{first, second}, true)
	l.link(t, orgA, first)
	if result := l.probe(orgA).tested(t); result.Outcome != "ok" {
		t.Fatalf("provider test: %+v", result)
	}
	if got := l.save(orgA, ProviderCompatible, map[string]string{"decision_model": sim.ModelCompatible, "input_price": "1"}); got.status != http.StatusOK || !l.declared(orgA).PrivacyConfirmed {
		t.Fatalf("a change that keeps the receiver must keep the declaration: %d %s", got.status, got.body)
	}
	if got := l.save(orgA, ProviderCompatible, map[string]string{"address": first.server.URL + "/elsewhere/v1"}); got.status != http.StatusOK || !l.declared(orgA).PrivacyConfirmed {
		t.Fatalf("the same host is the same receiver: %d %s", got.status, got.body)
	}
	if got := l.save(orgA, ProviderCompatible, map[string]string{"address": second.base, "api_key": second.key}); got.status != http.StatusOK {
		t.Fatalf("address change: %d %s", got.status, got.body)
	}
	moved := l.declared(orgA)
	if moved.PrivacyConfirmed || moved.PrivacyConfirmedBy != "" || !moved.PrivacyConfirmedAt.IsZero() || moved.Provider != ProviderCompatible {
		t.Fatalf("the declaration was given for another receiver and must be withdrawn: %+v", moved)
	}
	if got := l.probe(orgA); got.status != http.StatusConflict || got.code() != "PRIVACY_CONFIRMATION_REQUIRED" || l.calls(second) != 0 {
		t.Fatalf("nothing may be sent to the new receiver before the declaration is made again: %d %s, calls %d", got.status, got.body, l.calls(second))
	}
	l.send(orgA, siteA, l.sample())
	l.drain()
	if l.calls(second) != 0 {
		t.Fatal("a sample was sent to the new receiver without a declaration")
	}
	withdrawn := false
	for _, record := range actions(l.store.AuditTrail(orgA), "ai.settings_update") {
		encoded, _ := json.Marshal(record.Summary)
		withdrawn = withdrawn || strings.Contains(string(encoded), `"privacy_confirmed":false`) && strings.Contains(string(encoded), `"changed":["privacy_confirmed"]`)
	}
	if !withdrawn {
		t.Fatalf("the withdrawal must be in the audit trail: %+v", actions(l.store.AuditTrail(orgA), "ai.settings_update"))
	}
	l.put(orgA, SettingsInput{PrivacyConfirmed: ptr(true)})
	if result := l.probe(orgA).tested(t); result.Outcome != "ok" || l.calls(second) != 1 {
		t.Fatalf("after the new declaration the new receiver is used: %+v", result)
	}
	if got := l.remove(orgA, "/connections/"+ProviderCompatible); got.status != http.StatusOK {
		t.Fatalf("removal: %d %s", got.status, got.body)
	}
	if l.declared(orgA).PrivacyConfirmed {
		t.Fatal("removing the selected connection must withdraw the declaration")
	}
	if got := l.save(orgA, ProviderCompatible, map[string]string{"address": first.base, "decision_model": sim.ModelCompatible, "api_key": first.key}); got.status != http.StatusOK {
		t.Fatalf("stored again: %d %s", got.status, got.body)
	}
	before := l.calls(first)
	if got := l.probe(orgA); got.code() != "PRIVACY_CONFIRMATION_REQUIRED" || l.calls(first) != before {
		t.Fatalf("a connection stored again needs a declaration of its own: %d %s", got.status, got.body)
	}
}

func TestDeclarationIsWithdrawnWhenTheKeySourceOfTheBuiltInServiceChanges(t *testing.T) {
	l := newLinked(t, nil, false)
	mine := "ck_" + strings.Repeat("n", 24)
	l.put(orgA, celerisOn("5.00"))
	l.put(orgB, celerisOn("5.00"))
	if got := l.save(orgA, ProviderCeleris, map[string]string{"api_key": mine}); got.status != http.StatusOK {
		t.Fatalf("panel key: %d %s", got.status, got.body)
	}
	if l.declared(orgA).PrivacyConfirmed || !l.declared(orgB).PrivacyConfirmed {
		t.Fatalf("calls move to the account of the organisation, the declaration made for the account of the installation must be withdrawn for this organisation only: %+v %+v", l.declared(orgA), l.declared(orgB))
	}
	if got := l.probe(orgA); got.code() != "PRIVACY_CONFIRMATION_REQUIRED" {
		t.Fatalf("no call before the new declaration: %d %s", got.status, got.body)
	}
	l.put(orgA, SettingsInput{PrivacyConfirmed: ptr(true)})
	if got := l.save(orgA, ProviderCeleris, map[string]string{"api_key": "ck_" + strings.Repeat("o", 24)}); got.status != http.StatusOK || !l.declared(orgA).PrivacyConfirmed {
		t.Fatalf("replacing the own key keeps the key source: %d %s", got.status, got.body)
	}
	if got := l.remove(orgA, "/connections/"+ProviderCeleris+"/key"); got.status != http.StatusOK {
		t.Fatalf("key removal: %d %s", got.status, got.body)
	}
	if l.declared(orgA).PrivacyConfirmed {
		t.Fatal("calls would move to the key of the installation, the declaration must be withdrawn")
	}
	l.send(orgA, siteA, l.sample())
	l.drain()
	if got := l.probe(orgA); got.code() != "PRIVACY_CONFIRMATION_REQUIRED" || l.external.classifier.count() != 0 {
		t.Fatalf("nothing may go out under the key of the installation before the declaration is made again: %d %s, calls %d", got.status, got.body, l.external.classifier.count())
	}
	l.put(orgA, SettingsInput{PrivacyConfirmed: ptr(true)})
	if result := l.probe(orgA).tested(t); result.Outcome != "ok" || l.external.classifier.count() != 1 {
		t.Fatalf("after the new declaration the key of the installation is used: %+v", result)
	}
}

func TestAddressRefusalDoesNotTellWhatANameResolvesTo(t *testing.T) {
	l := newLinked(t, nil, false)
	l.lookup.set("wiki.corp.example.net", []string{privateAddress})
	l.lookup.set("meta.corp.example.net", []string{"169.254.169.254"})
	l.lookup.set("loop.corp.example.net", []string{"127.0.0.1"})
	secret := keyOf("y")
	strip := func(body []byte) string {
		var fields map[string]any
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatalf("answer is not JSON: %s", body)
		}
		delete(fields, "request_id")
		encoded, _ := json.Marshal(fields)
		return string(encoded)
	}
	answers := map[string]string{}
	for host, class := range map[string]string{
		"wiki.corp.example.net": "private", "meta.corp.example.net": "metadata", "loop.corp.example.net": "loopback", "absent.corp.example.net": "unresolved",
		"10.1.2.3": "private", "wiki.internal": "name",
	} {
		got := l.save(orgA, ProviderCompatible, map[string]string{"address": "https://" + host + "/v1", "decision_model": "judge-small", "api_key": secret})
		if got.status != http.StatusBadRequest || got.code() != "ENDPOINT_TARGET_FORBIDDEN" || got.refusal() != "forbidden" {
			t.Errorf("%s: the answer must not name the class %q of the target: %d %s", host, class, got.status, got.body)
		}
		answers[host] = strip(got.body)
		logged := false
		for _, line := range strings.Split(l.logs.String(), "\n") {
			logged = logged || strings.Contains(line, "host="+host+" ") && strings.Contains(line, "class="+class)
		}
		if !logged {
			t.Errorf("%s: the server log should keep the class %q for the operator", host, class)
		}
	}
	for host, answer := range answers {
		if answer != answers["absent.corp.example.net"] {
			t.Errorf("a name that exists inside (%s) is answered differently from one that does not: %s / %s", host, answer, answers["absent.corp.example.net"])
		}
	}
	if strings.Contains(l.logs.String(), secret) || strings.Contains(l.logs.String(), "/v1") {
		t.Fatalf("the log line of a refusal must carry neither the key nor the path: %s", l.logs.String())
	}
	if got := l.save(orgA, ProviderCompatible, map[string]string{"address": "http://wiki.corp.example.net/v1", "decision_model": "judge-small"}); got.code() != "ENDPOINT_URL_INVALID" || got.refusal() != "scheme" {
		t.Fatalf("a refusal about the form of the address stays precise: %d %s", got.status, got.body)
	}
}

func haltedKeyID(t *testing.T, seal byte, org, site string, custom bool) string {
	t.Helper()
	rejected := failing(status(ai.ErrUnauthorized, http.StatusUnauthorized))
	h := newHarness(t, func(deps *Deps) {
		deps.SealKey = bytes.Repeat([]byte{seal}, 32)
		deps.Connect = func(ConnectionSpec) (Connected, error) {
			return Connected{External: &fakeExternal{classifier: &fakeClassifier{fallback: rejected}, estimate: estimateNano}}, nil
		}
	})
	h.external.classifier.always(rejected)
	ctx := context.Background()
	on := celerisOn("5.00")
	if custom {
		sealed, err := h.svc.sealer.seal(org, ProviderCompatible, keyOf("z"))
		if err != nil {
			t.Fatal(err)
		}
		now := h.clock.Now()
		if _, err := h.store.SaveConnection(ctx, org, ProviderCompatible, func(Connection, bool) (Connection, AuditEntry, error) {
			return Connection{Address: "https://models.example.net/v1", DecisionModel: "judge-small", DraftModel: "judge-small", SealedKey: sealed, KeyUpdatedAt: now, UpdatedAt: now}, AuditEntry{}, nil
		}); err != nil {
			t.Fatal(err)
		}
		on = compatibleOn("5.00")
	}
	h.put(org, on)
	h.accept(org, site, h.sample())
	h.drain()
	health, err := h.store.Health(ctx, org)
	if err != nil || !health.Halted || health.KeyID == "" || len(health.KeyID) > 64 {
		t.Fatalf("a rejected key should halt the provider and leave a fingerprint: %+v %v", health, err)
	}
	return health.KeyID
}

func TestKeyFingerprintInTheDatabaseIsKeyedAndBound(t *testing.T) {
	unkeyed := sha256.Sum256([]byte(strings.Join([]string{"wafcore-ai-connection-fingerprint", orgA, ProviderCompatible, "https://models.example.net/v1", "judge-small", "judge-small", keyOf("z")}, "\x00")))
	for name, custom := range map[string]bool{"custom endpoint": true, "installation key": false} {
		here, again := haltedKeyID(t, 7, orgA, siteA, custom), haltedKeyID(t, 7, orgA, siteA, custom)
		if here != again {
			t.Errorf("%s: replicas with the same secret must agree on the fingerprint: %s %s", name, here, again)
		}
		if elsewhere := haltedKeyID(t, 8, orgA, siteA, custom); elsewhere == here {
			t.Errorf("%s: the fingerprint does not depend on the secret of the installation, a database backup alone can test key guesses", name)
		}
		if neighbour := haltedKeyID(t, 7, orgB, siteB, custom); neighbour == here {
			t.Errorf("%s: two organisations with the same key share a fingerprint", name)
		}
		if here == hex.EncodeToString(unkeyed[:8]) || here == "key-one" {
			t.Errorf("%s: the fingerprint is still the unkeyed one", name)
		}
	}
}
