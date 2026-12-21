package httpx

import (
	"net/http"
	"strconv"
)

func ClientProblem(w http.ResponseWriter, status int, label, code, field, id string) {
	header := w.Header()
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	body := make([]byte, 0, 160)
	body = append(body, `{"error":`...)
	body = strconv.AppendQuote(body, label)
	if code != "" {
		body = append(body, `,"code":`...)
		body = strconv.AppendQuote(body, code)
	}
	if field != "" {
		body = append(body, `,"field":`...)
		body = strconv.AppendQuote(body, field)
	}
	body = append(body, `,"request_id":`...)
	body = strconv.AppendQuote(body, id)
	body = append(body, '}', '\n')
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

func WriteBlock(w http.ResponseWriter, origin string, status int, reason, field, id string) {
	if origin != "validation" {
		ClientProblem(w, status, "forbidden", "", "", id)
		return
	}
	label := "invalid_request"
	switch status {
	case http.StatusRequestEntityTooLarge:
		label = "payload_too_large"
	case http.StatusUnsupportedMediaType:
		label = "unsupported_media_type"
	}
	ClientProblem(w, status, label, reason, field, id)
}

func WriteRateLimited(w http.ResponseWriter, retryAfter int, id string) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	ClientProblem(w, http.StatusTooManyRequests, "rate_limited", "", "", id)
}

func WriteUnavailable(w http.ResponseWriter, retryAfter int, id string) {
	if retryAfter < 1 {
		retryAfter = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	ClientProblem(w, http.StatusServiceUnavailable, "unavailable", "", "", id)
}
