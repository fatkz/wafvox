package alerts

import (
	"context"
	"math"
	"sync"
	"time"
)

const (
	silentFloor        = 2 * time.Minute
	certificateHorizon = 91 * 24 * time.Hour
)

type AgentRecord struct {
	AgentID             string
	SiteID              string
	EnrolledAt          time.Time
	LastSeen            time.Time
	CertificateNotAfter time.Time
}

type Fleet interface {
	Agents(ctx context.Context, org string) ([]AgentRecord, error)
}

type MemoryFleet struct {
	mu     sync.Mutex
	agents map[string][]AgentRecord
}

func NewMemoryFleet() *MemoryFleet {
	return &MemoryFleet{agents: map[string][]AgentRecord{}}
}

func (f *MemoryFleet) Set(org string, records ...AgentRecord) {
	f.mu.Lock()
	f.agents[org] = append([]AgentRecord(nil), records...)
	f.mu.Unlock()
}

func (f *MemoryFleet) Agents(_ context.Context, org string) ([]AgentRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]AgentRecord(nil), f.agents[org]...), nil
}

func AgentSilent(fleet Fleet) Feed {
	return Feed{Name: "agent_silent", Kinds: []string{KindAgentSilent}, Source: SourceFunc(func(ctx context.Context, org string, at time.Time) ([]Finding, error) {
		agents, err := fleet.Agents(ctx, org)
		if err != nil {
			return nil, err
		}
		out := []Finding{}
		for _, agent := range agents {
			since, heartbeat := agent.LastSeen, "stale"
			if since.IsZero() {
				since, heartbeat = agent.EnrolledAt, "never"
			}
			if since.IsZero() || at.Sub(since) < silentFloor {
				continue
			}
			out = append(out, Finding{
				Key: KindAgentSilent + ":" + agent.AgentID, Kind: KindAgentSilent, Severity: SeverityWarning, SiteID: agent.SiteID, AgentID: agent.AgentID,
				Numbers: map[string]float64{"silent_minutes": math.Floor(at.Sub(since).Minutes())}, Codes: map[string]string{"heartbeat": heartbeat},
				FirstSeen: since.Add(silentFloor), LastSeen: at,
			})
		}
		return out, nil
	})}
}

func CertificateExpiry(fleet Fleet) Feed {
	return Feed{Name: "agent_certificate", Kinds: []string{KindAgentCertificate}, Source: SourceFunc(func(ctx context.Context, org string, at time.Time) ([]Finding, error) {
		agents, err := fleet.Agents(ctx, org)
		if err != nil {
			return nil, err
		}
		out := []Finding{}
		for _, agent := range agents {
			if agent.CertificateNotAfter.IsZero() {
				continue
			}
			left := agent.CertificateNotAfter.Sub(at)
			if left > certificateHorizon {
				continue
			}
			state, severity := "expiring", SeverityWarning
			if left <= 0 {
				state, severity = "expired", SeverityCritical
			}
			out = append(out, Finding{
				Key: "agent_certificate:" + agent.AgentID, Kind: KindAgentCertificate, Severity: severity, SiteID: agent.SiteID, AgentID: agent.AgentID,
				Numbers: map[string]float64{"days_left": math.Floor(left.Hours() / 24), "hours_left": math.Floor(left.Hours())}, Codes: map[string]string{"state": state},
				FirstSeen: at, LastSeen: at,
			})
		}
		return out, nil
	})}
}
