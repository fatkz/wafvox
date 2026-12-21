package sim

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
)

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(data []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(data)
}

func (r *recorder) Flush() {
	if flusher, ok := r.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("connection cannot be hijacked")
	}
	return hijacker.Hijack()
}

func (r *recorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func answer(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func refuse(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnknown):
		answer(w, http.StatusNotFound, map[string]string{"code": "PROVIDER_UNKNOWN"})
	case errors.Is(err, ErrUnsupported):
		answer(w, http.StatusNotImplemented, map[string]string{"code": "KNOB_NOT_SUPPORTED"})
	case errors.Is(err, ErrInput):
		answer(w, http.StatusBadRequest, map[string]string{"code": "BODY_INVALID"})
	default:
		answer(w, http.StatusBadGateway, map[string]string{"code": "KNOB_FAILED", "detail": err.Error()})
	}
}

func decode(r *http.Request, into any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8192))
	if err != nil {
		return ErrInput
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil || decoder.More() {
		return ErrInput
	}
	return nil
}

func retryText(value any) (string, bool) {
	switch typed := value.(type) {
	case nil:
		return "", true
	case string:
		return typed, true
	case float64:
		if typed < 0 || typed > 86400 || typed != float64(int(typed)) {
			return "", false
		}
		return fmt.Sprint(int(typed)), true
	}
	return "", false
}

func (s *Sim) knob(r *http.Request, provider, name string) error {
	if _, ok := s.unit(provider); !ok {
		return ErrUnknown
	}
	switch name {
	case "reset":
		return s.Reset(provider)
	case "seed":
		var in struct {
			Address string `json:"address"`
			CIDR    string `json:"cidr"`
		}
		if err := decode(r, &in); err != nil {
			return err
		}
		if (in.Address == "") == (in.CIDR == "") {
			return ErrInput
		}
		return s.Seed(provider, in.Address+in.CIDR)
	case "fail":
		var in struct {
			Status     int `json:"status"`
			RetryAfter any `json:"retry_after"`
			Count      int `json:"count"`
		}
		if err := decode(r, &in); err != nil {
			return err
		}
		if query := r.URL.Query(); in.Status == 0 && query.Get("status") != "" {
			status, err := strconv.Atoi(query.Get("status"))
			if err != nil {
				return ErrInput
			}
			in.Status = status
			if raw := query.Get("count"); raw != "" {
				count, err := strconv.Atoi(raw)
				if err != nil {
					return ErrInput
				}
				in.Count = count
			}
		}
		retry, ok := retryText(in.RetryAfter)
		if !ok {
			return ErrInput
		}
		return s.Fail(provider, in.Status, retry, in.Count)
	case "drop":
		return s.Drop(provider)
	case "delay":
		var in Delay
		if err := decode(r, &in); err != nil {
			return err
		}
		return s.Delay(provider, in)
	case "revoke":
		return s.Revoke(provider)
	case "restore":
		return s.Restore(provider)
	case "scope":
		var in Binding
		if err := decode(r, &in); err != nil {
			return err
		}
		return s.Scope(provider, in)
	case "restart":
		return s.Restart(provider)
	case "refresh":
		return s.Refresh(r.Context(), provider)
	case "offline":
		var in struct {
			Offline *bool `json:"offline"`
		}
		if err := decode(r, &in); err != nil {
			return err
		}
		if in.Offline == nil {
			return ErrInput
		}
		return s.Offline(provider, *in.Offline)
	}
	return ErrUnsupported
}

func (s *Sim) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		mounted := len(s.units) == len(s.order)
		s.mu.RUnlock()
		if !mounted {
			answer(w, http.StatusServiceUnavailable, map[string]string{"status": "incomplete"})
			return
		}
		answer(w, http.StatusOK, map[string]any{"status": "ok", "providers": len(s.order)})
	})
	mux.HandleFunc("GET /__sim/manifest", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusOK, s.Manifest())
	})
	mux.HandleFunc("GET /__sim/{provider}/state", func(w http.ResponseWriter, r *http.Request) {
		state, err := s.State(r.PathValue("provider"))
		if err != nil {
			refuse(w, err)
			return
		}
		answer(w, http.StatusOK, state)
	})
	mux.HandleFunc("POST /__sim/{provider}/{knob}", func(w http.ResponseWriter, r *http.Request) {
		provider, name := r.PathValue("provider"), r.PathValue("knob")
		if err := s.knob(r, provider, name); err != nil {
			refuse(w, err)
			return
		}
		answer(w, http.StatusOK, map[string]string{"provider": provider, "knob": name})
	})
	mux.HandleFunc("/__sim/", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusNotFound, map[string]string{"code": "NOT_FOUND"})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		provider, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		made, ok := s.unit(provider)
		if !ok || made.handler == nil {
			answer(w, http.StatusNotFound, map[string]string{"code": "PROVIDER_UNKNOWN"})
			return
		}
		seen := &recorder{ResponseWriter: w}
		made.handler.ServeHTTP(seen, r)
		made.served(seen.status)
	})
	return mux
}
