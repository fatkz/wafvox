package agentlink

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"wafcore/internal/modelwire"
)

type identities struct {
	mu      sync.Mutex
	current *Identity
	failure error
	loads   int
}

func (i *identities) load() (*Identity, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.loads++
	if i.failure != nil {
		return nil, i.failure
	}
	return i.current, nil
}

func (i *identities) set(id *Identity, failure error) {
	i.mu.Lock()
	i.current, i.failure = id, failure
	i.mu.Unlock()
}

func (i *identities) count() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.loads
}

func (f *fake) figures() (int, int, string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns, len(f.bodies), f.peers[len(f.peers)-1], f.bodies[len(f.bodies)-1]
}

type stepped struct {
	mu sync.Mutex
	at time.Time
}

func (s *stepped) now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.at
}

func (s *stepped) add(d time.Duration) {
	s.mu.Lock()
	s.at = s.at.Add(d)
	s.mu.Unlock()
}

func deciding(t *testing.T) (*fake, Link, *identities, *Decider, *stepped) {
	t.Helper()
	f, link := start(t)
	id, err := link.Enroll(context.Background(), "CODE", "edge-1", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	source := &identities{current: id}
	clock := &stepped{at: time.Date(2027, 1, 5, 9, 0, 0, 0, time.UTC)}
	decider := link.Decider(source.load)
	decider.now = clock.now
	t.Cleanup(decider.Close)
	return f, link, source, decider, clock
}

func TestDeciderKeepsOneConnectionAndOneIdentityRead(t *testing.T) {
	f, _, source, decider, clock := deciding(t)
	before, _, _, _ := f.figures()
	for round := range 20 {
		reply, err := decider.Decide(context.Background(), modelwire.Request{RequestID: "req_1"})
		if err != nil || reply.Model != "celeris-1.1-decision" || reply.Refused != "" || len(reply.Verdicts) != 0 {
			t.Fatalf("round %d: %+v %v", round, reply, err)
		}
	}
	conns, calls, peer, body := f.figures()
	if conns-before != 1 || peer != source.current.AgentID || body != `{"request_id":"req_1","samples":[]}` {
		t.Fatalf("twenty decisions opened %d connections, peer %q, body %s", conns-before, peer, body)
	}
	if source.count() != 1 {
		t.Fatalf("the identity was read %d times for twenty decisions", source.count())
	}
	clock.add(deciderRecheck)
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); err != nil {
		t.Fatal(err)
	}
	if again, total, _, _ := f.figures(); source.count() != 2 || again != conns || total != calls+1 {
		t.Fatalf("an unchanged certificate must keep the connection: reads %d, connections %d then %d", source.count(), conns, again)
	}
}

func TestDeciderFollowsANewCertificate(t *testing.T) {
	f, link, source, decider, clock := deciding(t)
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); err != nil {
		t.Fatal(err)
	}
	first, _, _, _ := f.figures()
	f.mu.Lock()
	f.override = "1f1e1d1c-1b1a-4918-8716-151413121110"
	f.mu.Unlock()
	renewed, err := link.Enroll(context.Background(), "CODE", "edge-1", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	enrolled, _, _, _ := f.figures()
	source.set(renewed, nil)
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); err != nil {
		t.Fatal(err)
	}
	if _, _, peer, _ := f.figures(); peer == renewed.AgentID {
		t.Fatal("the new certificate was used before the identity was read again")
	}
	clock.add(deciderRecheck)
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); err != nil {
		t.Fatal(err)
	}
	conns, _, peer, _ := f.figures()
	if peer != renewed.AgentID || conns != enrolled+1 || first == conns {
		t.Fatalf("after the certificate changed the peer is %q on %d connections (%d before)", peer, conns, enrolled)
	}
	source.set(nil, errors.New("the identity is being rewritten"))
	clock.add(deciderRecheck)
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); err != nil {
		t.Fatalf("an identity that cannot be read for a moment must not stop decisions: %v", err)
	}
	if again, _, peer, _ := f.figures(); again != conns || peer != renewed.AgentID {
		t.Fatalf("the connection was dropped: %d then %d", conns, again)
	}
}

func TestDeciderReadsTheIdentityAgainAfterAFailedHandshakeOrARefusal(t *testing.T) {
	f, _, source, decider, _ := deciding(t)
	good := source.current
	_, other := start(t)
	foreign, err := other.Enroll(context.Background(), "CODE", "edge-9", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	source.set(foreign, nil)
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("a certificate of another authority must fail the handshake, got %v", err)
	}
	source.set(good, nil)
	reads := source.count()
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); err != nil {
		t.Fatalf("the next decision must use the identity on disk: %v", err)
	}
	if source.count() != reads+1 {
		t.Fatalf("the identity was read %d times after a failed handshake, want one more than %d", source.count(), reads)
	}
	f.mu.Lock()
	f.status = 403
	f.mu.Unlock()
	var refused *Rejected
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); !errors.As(err, &refused) || refused.Status != 403 {
		t.Fatalf("want the refusal, got %v", err)
	}
	f.mu.Lock()
	f.status = 0
	f.mu.Unlock()
	reads = source.count()
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); err != nil || source.count() != reads+1 {
		t.Fatalf("after a refusal the identity must be read again: %v, reads %d then %d", err, reads, source.count())
	}
}

func TestDeciderNeedsAnIdentityAndRespectsTheDeadline(t *testing.T) {
	f, link := start(t)
	source := &identities{failure: errors.New("not enrolled")}
	decider := link.Decider(source.load)
	t.Cleanup(decider.Close)
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); !errors.Is(err, ErrIdentity) {
		t.Fatalf("want the identity failure, got %v", err)
	}
	f.mu.Lock()
	conns := f.conns
	f.mu.Unlock()
	if conns != 0 {
		t.Fatalf("an agent without an identity opened %d connections", conns)
	}
	id, err := link.Enroll(context.Background(), "CODE", "edge-1", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	source.set(id, nil)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	begin := time.Now()
	if _, err := decider.Decide(ended, modelwire.Request{}); err == nil || time.Since(begin) > 2*time.Second {
		t.Fatalf("a decision with an ended context must fail at once: %v after %s", err, time.Since(begin))
	}
	reads := source.count()
	if _, err := decider.Decide(context.Background(), modelwire.Request{}); err != nil || source.count() != reads {
		t.Fatalf("an ended context is no reason to read the identity again: %v, reads %d then %d", err, reads, source.count())
	}
}
