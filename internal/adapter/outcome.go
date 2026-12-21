package adapter

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

const (
	outcomeTimeout = 2 * time.Second
	outcomeTries   = 3
	outcomeBackoff = 100 * time.Millisecond
)

type outcome struct {
	eventID    string
	decisionID string
	requestID  string
	applied    string
	status     int
	at         time.Time
}

func (o *outcome) encode() []byte {
	buf := make([]byte, 0, 192+len(o.eventID)+len(o.decisionID)+len(o.requestID))
	buf = append(buf, `{"event_id":`...)
	buf = appendString(buf, o.eventID)
	buf = append(buf, `,"decision_id":`...)
	buf = appendString(buf, o.decisionID)
	buf = append(buf, `,"request_id":`...)
	buf = appendString(buf, o.requestID)
	buf = append(buf, `,"applied":`...)
	buf = appendString(buf, o.applied)
	if o.status != 0 {
		buf = append(buf, `,"http_status":`...)
		buf = strconv.AppendInt(buf, int64(o.status), 10)
	}
	buf = append(buf, `,"observed_at":"`...)
	buf = o.at.UTC().AppendFormat(buf, time.RFC3339)
	return append(buf, '"', '}')
}

func (a *Adapter) enqueue(decisionID, requestID, applied string, status int) {
	o := outcome{eventID: a.newID("evt_"), decisionID: decisionID, requestID: requestID, applied: applied, status: status, at: a.now()}
	a.gate.RLock()
	if !a.closed {
		select {
		case a.queue <- o:
			a.gate.RUnlock()
			return
		default:
		}
	}
	a.gate.RUnlock()
	a.stats.outcomeDropped.Add(1)
}

func (a *Adapter) deliver(o *outcome) {
	payload := o.encode()
	count := len(a.outcomeURLs)
	start := turn(&a.outcomeTurn, count)
	for try := range outcomeTries {
		if try > 0 {
			timer := time.NewTimer(outcomeBackoff << (try - 1))
			select {
			case <-timer.C:
			case <-a.work.Done():
				timer.Stop()
			}
		}
		if a.work.Err() != nil {
			break
		}
		status, _, err := a.post(a.work, a.outcomeURLs[(start+try)%count], payload, outcomeTimeout, false)
		if retryable(status, err) {
			continue
		}
		if status == http.StatusAccepted {
			a.stats.outcomeSent.Add(1)
		} else {
			a.stats.outcomeRejected.Add(1)
		}
		return
	}
	a.stats.outcomeDropped.Add(1)
}

func (a *Adapter) run() {
	defer close(a.done)
	for {
		select {
		case o := <-a.queue:
			a.deliver(&o)
		case <-a.stop:
			for {
				select {
				case o := <-a.queue:
					a.deliver(&o)
				default:
					return
				}
			}
		}
	}
}

func (a *Adapter) Close(ctx context.Context) error {
	a.once.Do(func() {
		a.gate.Lock()
		a.closed = true
		a.gate.Unlock()
		close(a.stop)
	})
	select {
	case <-a.done:
		a.halt()
		return nil
	case <-ctx.Done():
		a.halt()
		<-a.done
		return ctx.Err()
	}
}
