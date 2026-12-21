package agentlink

import (
	"context"
	"net/http"
)

func (l Link) ReportArrival(ctx context.Context, id *Identity, arrival any) error {
	var out struct {
		Recorded bool `json:"recorded"`
	}
	return l.exchange(ctx, id, "/agent/v1/connection/arrivals", arrival, &out, http.StatusOK, 4<<10)
}

func (l Link) ReportEntries(ctx context.Context, id *Identity, epoch string, counts map[string]uint64) error {
	var out struct {
		Recorded bool `json:"recorded"`
	}
	return l.exchange(ctx, id, "/agent/v1/connection/traffic", map[string]any{"epoch": epoch, "counts": counts}, &out, http.StatusOK, 4<<10)
}
