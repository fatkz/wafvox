package gateway

import (
	"io"
	"net/http"

	"wafcore/internal/engine"
	"wafcore/internal/httpx"
	"wafcore/internal/policy"
)

func limitSession(v *visit) string {
	if v == nil || !v.valid || v.minted {
		return ""
	}
	return v.ref
}

func limited(w http.ResponseWriter, r *http.Request, rec *Record, d engine.Decision, ex *exchange, inspected int) outcome {
	rec.Applied, rec.HTTPStatus = engine.ActionRateLimit, d.ClientStatus
	if ex.trusted && r.ContentLength != 0 {
		drain := int64(proxyDrain)
		if inspected > policy.MaxInspectedBody {
			drain = uploadDrain
		}
		io.CopyN(io.Discard, r.Body, drain)
	}
	if ex.visit != nil && ex.visit.cookie != "" {
		w.Header().Add("Set-Cookie", ex.visit.cookie)
	}
	httpx.WriteRateLimited(w, d.RetryAfterSeconds, ex.id)
	return rateLimited
}
