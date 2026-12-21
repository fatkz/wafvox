package mail

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	StateStored = "stored"
	StateQueued = "queued"
	StateSent   = "sent"
	StateFailed = "failed"
)

type claimed struct {
	ID        int64
	ServerOrg *string
	Recipient string
	Kind      string
	Subject   string
	Body      string
	Attempts  int
}

type outcome struct {
	state string
	code  string
	next  *time.Time
}

func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(s.poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for ctx.Err() == nil {
			more, err := s.DeliverOne(ctx)
			if err != nil {
				s.logger.Warn("mail delivery round failed")
				break
			}
			if !more {
				break
			}
		}
	}
}

func (s *Service) DeliverOne(ctx context.Context) (bool, error) {
	var item claimed
	found := false
	err := s.app.System(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, "SELECT id, server_org::text, recipient, kind, subject, body, attempts FROM waf.mail_claim($1, $2::interval)", s.app.Now(), claimLease.String()).
			Scan(&item.ID, &item.ServerOrg, &item.Recipient, &item.Kind, &item.Subject, &item.Body, &item.Attempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil || !found {
		return false, err
	}
	result := s.deliver(ctx, item)
	settle := context.WithoutCancel(ctx)
	err = s.app.System(settle, func(tx pgx.Tx) error {
		_, err := tx.Exec(settle, "SELECT waf.mail_settle($1, $2, $3, $4, $5, $6)", s.app.Now(), item.ID, item.Attempts, result.state, result.code, result.next)
		return err
	})
	if err != nil {
		return false, err
	}
	org := ""
	if item.ServerOrg != nil {
		org = *item.ServerOrg
	}
	switch result.state {
	case StateSent:
		s.logger.Info("mail delivered", "id", item.ID, "kind", item.Kind, "org", org, "attempt", item.Attempts)
	case StateStored:
		s.logger.Info("mail kept stored without a mail server", "id", item.ID, "kind", item.Kind)
	default:
		s.logger.Warn("mail delivery failed", "id", item.ID, "kind", item.Kind, "org", org, "attempt", item.Attempts, "code", result.code, "state", result.state)
	}
	return true, nil
}

func (s *Service) retry(item claimed, code string) outcome {
	if item.Attempts >= maxAttempts || code == CodeRecipientInvalid {
		return outcome{state: StateFailed, code: code}
	}
	step := s.backoff[min(item.Attempts, len(s.backoff))-1]
	next := s.app.Now().Add(step)
	return outcome{state: StateQueued, code: code, next: &next}
}

func (s *Service) deliver(ctx context.Context, item claimed) outcome {
	if item.ServerOrg == nil {
		return outcome{state: StateStored}
	}
	org := *item.ServerOrg
	var current record
	found := false
	err := s.app.Tx(ctx, org, "", func(tx pgx.Tx) error {
		var err error
		current, found, err = load(ctx, tx, org, false)
		return err
	})
	if err != nil {
		return s.retry(item, "store_unavailable")
	}
	if !found {
		return outcome{state: StateStored}
	}
	server, err := s.server(org, current)
	if err != nil {
		return s.retry(item, "password_unreadable")
	}
	err = s.transport.Send(ctx, server, Message{To: item.Recipient, Subject: item.Subject, Body: item.Body})
	if err == nil {
		return outcome{state: StateSent}
	}
	code := Code(err)
	if code == "" {
		code = CodeConnectFailed
	}
	return s.retry(item, code)
}
