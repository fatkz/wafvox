package tasks

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"wafcore/internal/waf"
)

const (
	codeConnectorUnavailable = "CONNECTOR_UNAVAILABLE"
	codeAddNotApplied        = "ADD_NOT_APPLIED"
	codeRemovalNotApplied    = "REMOVAL_NOT_APPLIED"
	codeCallAbandoned        = "CALL_ABANDONED"
	saveTimeout              = 10 * time.Second
	holdPoll                 = 10 * time.Millisecond
)

var events = map[string]string{
	ResultPreview: "preview recorded", ResultOurs: "membership verified", ResultForeign: "foreign record found", ResultPending: "write accepted",
	ResultPoll: "probe pending", ResultRetry: "will retry", ResultFail: "permanent error", ResultKeep: "reads unsupported",
	ResultStale: "remote record lost", ResultAbsent: "removal verified", ResultLost: "ownership lost", ResultAgain: "removal will retry",
	ResultAwait: "removal accepted", ResultRedo: "extra write required",
}

func backoff(attempts int) time.Duration {
	if attempts < 0 {
		attempts = 0
	}
	if attempts >= 6 {
		return MaxBackoff
	}
	return time.Second << attempts
}

func (s *Service) pause(base time.Duration) time.Duration {
	extra := s.jitter(base)
	if extra < 0 {
		extra = 0
	}
	return base + extra
}

func member(detail Detail, lease Lease, removal bool) waf.Member {
	ip, _ := netip.ParseAddr(detail.IP)
	operation := detail.ActionID + "-add"
	if removal {
		operation = detail.ActionID + "-remove"
	}
	if lease.Epoch > 0 {
		operation += "-" + strconv.Itoa(lease.Epoch)
	}
	return waf.Member{
		ActionID: detail.ActionID, OperationID: operation, IP: ip, Scope: detail.Scope, ReasonCode: detail.ReasonCode,
		RequestedAt: detail.RequestedAt, ExpiresAt: detail.ExpiresAt, RemoteRef: lease.Ref, Claimed: lease.Claimed, Pending: lease.Operation,
	}
}

func (s *Service) Step(ctx context.Context, tenant, environment string) (bool, error) {
	if err := validSpace(tenant, environment); err != nil {
		return false, err
	}
	space := Space{tenant, environment}
	now := s.now()
	changed, err := s.store.Tick(ctx, space, now, s.lease, tickBatch)
	if err != nil {
		return false, err
	}
	for _, detail := range changed {
		s.note("timeout", detail)
	}
	lease, ok, err := s.store.Lease(ctx, LeaseInput{Space: space, Worker: s.worker, Now: now, Length: s.lease, Defer: deferDelay})
	if err != nil || !ok {
		return len(changed) > 0, err
	}
	if lease.Call == "" {
		s.note("transition", lease.Detail)
		return true, nil
	}
	done := s.execute(ctx, lease)
	done.Space, done.Lane, done.Token, done.ActionID, done.Version, done.Now = space, lease.Detail.Account, lease.Token, lease.Detail.ActionID, lease.Version, s.now()
	save, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
	defer cancel()
	detail, applied, err := s.store.Complete(save, done)
	if err != nil {
		return true, err
	}
	if !applied {
		s.note("lease lost", lease.Detail)
		return true, ErrLeaseLost
	}
	s.note(events[done.Result], detail)
	return true, nil
}

func (s *Service) Run(ctx context.Context, tenant, environment string, idle time.Duration) {
	if idle <= 0 {
		idle = time.Second
	}
	for ctx.Err() == nil {
		worked, err := s.Step(ctx, tenant, environment)
		if err != nil && ctx.Err() == nil {
			code := "STORE_FAILED"
			if errors.Is(err, ErrLeaseLost) {
				code = "LEASE_LOST"
			}
			s.remark("step error", tenant, environment, s.worker, code)
		}
		if worked && (err == nil || errors.Is(err, ErrLeaseLost)) {
			continue
		}
		timer := time.NewTimer(idle)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *Service) execute(ctx context.Context, lease Lease) Completion {
	detail := lease.Detail
	connector, err := s.resolve(ctx, detail.Tenant, detail.Environment, detail.ConnectorID, lease.Version)
	if err != nil {
		return s.failure(lease, err, codeConnectorUnavailable, false)
	}
	if connector == nil {
		return s.failure(lease, waf.Fail(waf.Temporary, codeConnectorUnavailable), "", false)
	}
	call, cancel := context.WithTimeout(ctx, s.lease*2/3)
	defer cancel()
	subject := member(detail, lease, lease.Kind == JobRemove || lease.Kind == JobUncheck)
	switch lease.Call {
	case CallPreview:
		steps, err := connector.Preview(waf.OpAdd, subject)
		if err != nil {
			return s.failure(lease, err, "", false)
		}
		return Completion{Result: ResultPreview, Steps: steps}
	case CallAdd:
		status, err := connector.Add(call, subject)
		if err != nil {
			return s.failure(lease, err, "", call.Err() != nil)
		}
		return s.added(lease, status)
	case CallRemove:
		status, err := connector.Remove(call, subject)
		if err != nil {
			return s.failure(lease, err, "", false)
		}
		return s.removed(lease, status)
	case CallStatus:
		status, err := connector.Status(call, subject)
		if err != nil {
			return s.failure(lease, err, "", false)
		}
		switch lease.Kind {
		case JobAdd:
			return s.joined(lease, status)
		case JobCheck:
			return s.checked(lease, status)
		default:
			return s.unchecked(lease, status)
		}
	}
	return s.failure(lease, waf.Fail(waf.Temporary, codeConnectorUnavailable), "", false)
}

func (s *Service) failure(lease Lease, err error, fallback string, abandoned bool) Completion {
	kind, code := waf.KindOf(err), waf.CodeOf(err)
	var typed *waf.Error
	if !errors.As(err, &typed) {
		if fallback != "" {
			code = fallback
		}
		if abandoned {
			kind, code = waf.Unknown, codeCallAbandoned
		}
	}
	delay := s.pause(backoff(lease.Detail.Attempts))
	done := Completion{Result: ResultRetry, Code: code, Delay: delay, Count: true, Maybe: abandoned && lease.Call == CallAdd}
	switch kind {
	case waf.Unknown:
		done.Maybe = lease.Call == CallAdd
		done.Claim = done.Maybe && typed != nil
	case waf.RateLimited:
		if typed != nil && typed.RetryAfter > delay {
			done.Delay = typed.RetryAfter
		}
		done.Hold = done.Delay
	case waf.Conflict:
		done.Conflict = true
		if lease.Conflicts < 3 {
			done.Delay, done.Count = 0, false
		}
	case waf.Auth:
		done.Pause = true
	case waf.Rejected, waf.Unsupported:
		switch lease.Kind {
		case JobAdd:
			done.Result = ResultFail
		case JobCheck:
			if kind == waf.Unsupported {
				done.Result = ResultKeep
			}
		case JobUncheck:
			if kind == waf.Unsupported {
				done.Result = ResultAgain
			}
		}
	}
	return done
}

func (s *Service) stamp(status waf.Status) time.Time {
	if status.CheckedAt.IsZero() {
		return s.now()
	}
	return status.CheckedAt
}

func proven(evidence string) string {
	if evidence == waf.EvidenceEnforcement {
		return waf.EvidenceEnforcement
	}
	return waf.EvidenceMembership
}

func accepted(evidence string) string {
	if evidence == waf.EvidenceFeed {
		return waf.EvidenceFeed
	}
	return waf.EvidenceAccepted
}

func reference(lease Lease, status waf.Status) string {
	if status.RemoteRef != "" {
		return status.RemoteRef
	}
	return lease.Ref
}

func (s *Service) poll(lease Lease, status waf.Status, result string) Completion {
	return Completion{Result: result, Operation: status.Operation, Delay: s.pause(backoff(lease.Detail.Attempts)), Count: true}
}

func unproven(lease Lease, status waf.Status) bool {
	return status.Owner == waf.OwnerForeign || (status.Owner != waf.OwnerOurs && !lease.Claimed)
}

func stalled(status waf.Status) bool {
	return status.Presence == waf.Pending && status.Operation == "" && (status.Evidence == waf.EvidenceNone || status.Evidence == "")
}

func (s *Service) added(lease Lease, status waf.Status) Completion {
	switch status.Presence {
	case waf.Present:
		if status.Owner != waf.OwnerOurs {
			return Completion{Result: ResultForeign, CheckedAt: s.stamp(status)}
		}
		if status.Evidence == waf.EvidenceMembership || status.Evidence == waf.EvidenceEnforcement {
			return Completion{Result: ResultOurs, Level: status.Evidence, Ref: status.RemoteRef, CheckedAt: s.stamp(status)}
		}
		return Completion{Result: ResultPending, Level: accepted(status.Evidence), Ref: status.RemoteRef, Operation: status.Operation, Delay: s.pause(backoff(0))}
	case waf.Pending:
		return Completion{Result: ResultPending, Level: accepted(status.Evidence), Ref: status.RemoteRef, Operation: status.Operation, Delay: s.pause(backoff(0))}
	}
	return s.failure(lease, waf.Fail(waf.Temporary, codeAddNotApplied), "", false)
}

func (s *Service) joined(lease Lease, status waf.Status) Completion {
	switch status.Presence {
	case waf.Present:
		if unproven(lease, status) {
			return Completion{Result: ResultForeign, CheckedAt: s.stamp(status)}
		}
		return Completion{Result: ResultOurs, Level: proven(status.Evidence), Ref: reference(lease, status), CheckedAt: s.stamp(status)}
	case waf.Pending:
		return Completion{Result: ResultPending, Level: accepted(status.Evidence), Ref: reference(lease, status), Operation: status.Operation, Delay: s.pause(backoff(0))}
	}
	return Completion{Result: ResultStale}
}

func (s *Service) checked(lease Lease, status waf.Status) Completion {
	if stalled(status) {
		return s.poll(lease, status, ResultRedo)
	}
	if status.Presence != waf.Present {
		return s.poll(lease, status, ResultPoll)
	}
	if unproven(lease, status) {
		return Completion{Result: ResultForeign, CheckedAt: s.stamp(status)}
	}
	return Completion{Result: ResultOurs, Level: proven(status.Evidence), Ref: reference(lease, status), CheckedAt: s.stamp(status)}
}

func gone(evidence string) string {
	if evidence == waf.EvidenceAccepted {
		return waf.EvidenceAccepted
	}
	return waf.EvidenceRemoval
}

func (s *Service) removed(lease Lease, status waf.Status) Completion {
	switch status.Presence {
	case waf.Absent:
		return Completion{Result: ResultAbsent, Level: gone(status.Evidence), CheckedAt: s.stamp(status)}
	case waf.Pending:
		return Completion{Result: ResultAwait, Operation: status.Operation, Delay: s.pause(backoff(0))}
	}
	if unproven(lease, status) {
		return Completion{Result: ResultLost, CheckedAt: s.stamp(status)}
	}
	return s.failure(lease, waf.Fail(waf.Temporary, codeRemovalNotApplied), "", false)
}

func (s *Service) unchecked(lease Lease, status waf.Status) Completion {
	switch status.Presence {
	case waf.Absent:
		return Completion{Result: ResultAbsent, Level: gone(status.Evidence), CheckedAt: s.stamp(status)}
	case waf.Pending:
		if stalled(status) {
			return s.poll(lease, status, ResultRedo)
		}
		return s.poll(lease, status, ResultPoll)
	}
	if unproven(lease, status) {
		return Completion{Result: ResultLost, CheckedAt: s.stamp(status)}
	}
	return s.poll(lease, status, ResultAgain)
}

func (s *Service) hold(ctx context.Context, space Space, lane string) (int64, error) {
	for {
		token, ok, err := s.store.Hold(ctx, space, lane, s.worker, s.now(), s.lease)
		if err != nil || ok {
			return token, err
		}
		timer := time.NewTimer(holdPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Service) Reconcile(ctx context.Context, tenant, environment, connectorID string, version int) (Drift, error) {
	var drift Drift
	if err := validSpace(tenant, environment); err != nil {
		return drift, err
	}
	if !connectorShape.MatchString(connectorID) || version < 1 {
		return drift, fmt.Errorf("%w: connector id or version", ErrInvalid)
	}
	space := Space{tenant, environment}
	paused, err := s.store.Paused(ctx, space, connectorID)
	if err != nil {
		return drift, err
	}
	if paused {
		return drift, ErrPaused
	}
	connector, err := s.resolve(ctx, tenant, environment, connectorID, version)
	if err != nil {
		return drift, err
	}
	if connector == nil {
		return drift, waf.Fail(waf.Temporary, codeConnectorUnavailable)
	}
	lane := connector.Account()
	if !plain(lane, 1, 200) {
		return drift, fmt.Errorf("%w: provider account", ErrInvalid)
	}
	token, err := s.hold(ctx, space, lane)
	if err != nil {
		return drift, err
	}
	defer func() {
		free, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
		defer cancel()
		s.store.Release(free, space, lane, token)
	}()
	call, cancel := context.WithTimeout(ctx, s.lease*2/3)
	defer cancel()
	ledger, err := s.store.Ledger(ctx, space, connectorID, s.now())
	if err != nil {
		return drift, err
	}
	tally := func(repair Repair) error {
		repair.Space, repair.ConnectorID, repair.Now = space, connectorID, s.now()
		outcome, err := s.store.Repair(ctx, repair)
		if err != nil {
			return err
		}
		switch outcome {
		case RepairedReadded:
			drift.Readded++
		case RepairedAdopted:
			drift.Adopted++
		case RepairedRemoved:
			drift.Removed++
		case RepairedUnknown:
			drift.Unknown++
		case RepairedInFlight:
			drift.InFlight++
		}
		return nil
	}
	settled := ledger[:0:0]
	for _, entry := range ledger {
		if entry.InFlight {
			drift.InFlight++
			continue
		}
		settled = append(settled, entry)
	}
	remotes, err := connector.Members(call)
	switch {
	case err == nil:
		known := make(map[string]bool, len(ledger))
		for _, entry := range ledger {
			known[entry.IP] = true
		}
		present := make(map[string]bool, len(remotes))
		for _, remote := range remotes {
			ip := remote.IP.Unmap()
			if !ip.IsValid() {
				drift.Unknown++
				continue
			}
			key := ip.String()
			present[key] = true
			if known[key] || remote.Owner == waf.OwnerForeign {
				continue
			}
			if remote.Owner != waf.OwnerOurs {
				drift.Unknown++
				continue
			}
			if err := tally(Repair{IP: key, Ref: remote.RemoteRef, Kind: RepairAdopt}); err != nil {
				return drift, err
			}
		}
		for _, entry := range settled {
			if entry.Removing || len(entry.Holders) == 0 || present[entry.IP] {
				continue
			}
			if err := tally(Repair{IP: entry.IP, Kind: RepairReadd}); err != nil {
				return drift, err
			}
		}
	case waf.KindOf(err) == waf.Unsupported:
		for _, entry := range settled {
			if entry.Removing || len(entry.Holders) == 0 {
				continue
			}
			detail, ok, err := s.store.Action(ctx, space, entry.Holders[0], s.now())
			if err != nil {
				return drift, err
			}
			if !ok {
				drift.Unknown++
				continue
			}
			status, err := connector.Status(call, member(detail, Lease{Ref: entry.Ref, Operation: entry.Operation, Claimed: true}, false))
			if err != nil {
				drift.Unknown++
				continue
			}
			if status.Presence != waf.Absent {
				continue
			}
			if err := tally(Repair{IP: entry.IP, Kind: RepairReadd}); err != nil {
				return drift, err
			}
		}
	default:
		return drift, waf.Fail(waf.KindOf(err), waf.CodeOf(err))
	}
	now := s.now()
	if drift.Unknown > 0 {
		err = s.store.Raise(ctx, space, Alert{Kind: AlertReconcile, Severity: SeverityMedium, ConnectorID: connectorID, Code: AlertReconcile, At: now}, connectorID, now)
	} else {
		err = s.store.Settle(ctx, space, AlertReconcile, connectorID, now)
	}
	s.remark("reconciliation", tenant, environment, connectorID, fmt.Sprintf("R%d-A%d-S%d-U%d-I%d", drift.Readded, drift.Adopted, drift.Removed, drift.Unknown, drift.InFlight))
	return drift, err
}
