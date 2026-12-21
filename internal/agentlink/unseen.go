package agentlink

import (
	"context"
	"net/http"
)

func (l Link) ReportUnseen(ctx context.Context, id *Identity, batch any) error {
	var out struct {
		Recorded int `json:"recorded"`
	}
	return l.exchange(ctx, id, "/agent/v1/policy/unseen", batch, &out, http.StatusOK, 4<<10)
}
