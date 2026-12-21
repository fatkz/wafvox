package alerts

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type closeLog struct {
	io.Reader
	closed bool
}

func (c *closeLog) Close() error {
	c.closed = true
	return nil
}

func lateReply(status int) (*http.Response, *closeLog) {
	body := &closeLog{Reader: strings.NewReader("ok")}
	return &http.Response{StatusCode: status, Body: body}, body
}

func TestAnswerAfterTheAttemptDeadlineIsATimeoutAndIsRetried(t *testing.T) {
	s := &sender{timeout: time.Second, limit: 1024}
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Millisecond))
	defer cancel()
	for _, status := range []int{http.StatusOK, http.StatusNoContent, http.StatusInternalServerError, http.StatusFound} {
		response, body := lateReply(status)
		got := s.answer(expired, time.Now(), response, nil)
		if got.delivered || !got.retry || got.errorClass != ErrorTimeout || got.statusClass != "" {
			t.Fatalf("status %d read after the deadline must count as a timeout that is retried, got %+v", status, got)
		}
		if !body.closed {
			t.Fatalf("the body of a late answer with status %d was left open", status)
		}
	}
	live, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	response, body := lateReply(http.StatusNoContent)
	if got := s.answer(live, time.Now(), response, nil); !got.delivered || got.retry || got.errorClass != "" || got.statusClass != "2xx" || !body.closed {
		t.Fatalf("an answer inside the deadline is a delivery: %+v, body closed %v", got, body.closed)
	}
	if got := s.answer(live, time.Now(), nil, errors.New("connection reset")); got.delivered || !got.retry || got.errorClass != ErrorConnection {
		t.Fatalf("a failed exchange inside the deadline is a connection failure: %+v", got)
	}
	if got := s.answer(expired, time.Now(), nil, errors.New("connection reset")); got.delivered || !got.retry || got.errorClass != ErrorTimeout {
		t.Fatalf("a failed exchange after the deadline is a timeout: %+v", got)
	}
}
