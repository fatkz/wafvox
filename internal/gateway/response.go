package gateway

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"wafcore/internal/engine"
)

const (
	replyForward = iota
	replyHold
	replyWouldHold
	replyUninspected
	replyResults
)

var replyResultLabels = [replyResults]string{"forward", "hold", "would_hold", "uninspected"}

const (
	ReasonTooLarge = "RESPONSE_TOO_LARGE"
	ReasonMedia    = "RESPONSE_MEDIA_UNEXPECTED"
	ReasonStatus   = "RESPONSE_STATUS_UNEXPECTED"
	ReasonEncoded  = "RESPONSE_ENCODED"
)

var replyReasonLabels = []string{engine.ResponseOK, engine.ResponseUnexpected, engine.ResponseMalformed, ReasonTooLarge, ReasonMedia, ReasonStatus, ReasonEncoded}

const replyReasons = 7

var errWithheld = errors.New("response withheld")

type replyRecord struct {
	action string
	would  string
	reason string
	field  string
}

type joined struct {
	io.Reader
	io.Closer
}

func reasonIndex(reason string) int {
	for index, label := range replyReasonLabels {
		if label == reason {
			return index
		}
	}
	return 0
}

func (g *Gateway) settleReply(ex *exchange, result int, reason, field string) error {
	g.metrics.replies[result][reasonIndex(reason)].Add(1)
	ex.reply.reason, ex.reply.field = reason, field
	switch result {
	case replyHold:
		ex.reply.action, ex.reply.would = "hold", "hold"
		return errWithheld
	case replyWouldHold:
		ex.reply.action, ex.reply.would = "forward", "hold"
	default:
		ex.reply.action, ex.reply.would = "forward", "forward"
	}
	return nil
}

func (g *Gateway) inspect(ex *exchange, resp *http.Response) error {
	plan, mode, ok := ex.snap.ResponsePlan(ex.route)
	if !ok {
		return nil
	}
	status := resp.StatusCode
	if resp.Request.Method == http.MethodHead || status < 200 || status == http.StatusNoContent || status == http.StatusNotModified {
		return nil
	}
	enforce := mode == engine.ModeEnforce
	unchecked := func(reason string, prefix []byte) error {
		if prefix != nil {
			resp.Body = joined{Reader: io.MultiReader(bytes.NewReader(prefix), resp.Body), Closer: resp.Body}
		}
		switch {
		case plan.Hold() && enforce:
			return g.settleReply(ex, replyHold, reason, "")
		case plan.Hold():
			return g.settleReply(ex, replyWouldHold, reason, "")
		}
		return g.settleReply(ex, replyUninspected, reason, "")
	}
	if len(plan.Statuses) > 0 {
		if !plan.Status(status) {
			return unchecked(ReasonStatus, nil)
		}
	} else if status > 299 {
		return nil
	}
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if !plan.Media(media) {
		return unchecked(ReasonMedia, nil)
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return unchecked(ReasonEncoded, nil)
	}
	limit := plan.Limit()
	if resp.ContentLength > int64(limit) {
		return unchecked(ReasonTooLarge, nil)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return err
	}
	if len(data) > limit {
		return unchecked(ReasonTooLarge, data)
	}
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.ContentLength = int64(len(data))
	resp.TransferEncoding = nil
	resp.Header.Set("Content-Length", strconv.Itoa(len(data)))
	verdict := ex.snap.CheckResponse(ex.route, data)
	switch {
	case verdict.OK:
		return g.settleReply(ex, replyForward, engine.ResponseOK, "")
	case enforce:
		return g.settleReply(ex, replyHold, verdict.Reason, verdict.Field)
	}
	return g.settleReply(ex, replyWouldHold, verdict.Reason, verdict.Field)
}
