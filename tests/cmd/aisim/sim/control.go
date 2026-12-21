package sim

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const maxKnobBytes = 8192

type knobInput struct {
	Endpoint     string `json:"endpoint"`
	Status       int    `json:"status"`
	RetryAfter   any    `json:"retry_after"`
	Count        int    `json:"count"`
	Milliseconds int    `json:"milliseconds"`
	Kind         string `json:"kind"`
	InputTokens  *int64 `json:"input_tokens"`
	CachedTokens *int64 `json:"cached_tokens"`
	OutputTokens *int64 `json:"output_tokens"`
}

var (
	textParameters   = []string{"endpoint", "kind", "retry_after"}
	numberParameters = []string{"status", "count", "milliseconds", "input_tokens", "cached_tokens", "output_tokens"}
)

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", jsonMedia)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func refuse(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnsupported):
		respond(w, http.StatusNotImplemented, map[string]string{"code": "KNOB_NOT_SUPPORTED"})
	default:
		respond(w, http.StatusBadRequest, map[string]string{"code": "BODY_INVALID"})
	}
}

func fromQuery(query url.Values) ([]byte, error) {
	fields := map[string]any{}
	for name, values := range query {
		if len(values) != 1 {
			return nil, ErrInput
		}
		switch {
		case contains(textParameters, name):
			fields[name] = values[0]
		case contains(numberParameters, name):
			number, err := strconv.ParseInt(values[0], 10, 64)
			if err != nil {
				return nil, ErrInput
			}
			fields[name] = number
		default:
			return nil, ErrInput
		}
	}
	return json.Marshal(fields)
}

func decode(r *http.Request) (knobInput, error) {
	var in knobInput
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxKnobBytes+1))
	if err != nil || len(raw) > maxKnobBytes {
		return in, ErrInput
	}
	if strings.TrimSpace(string(raw)) == "" {
		if raw, err = fromQuery(r.URL.Query()); err != nil {
			return in, ErrInput
		}
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil || decoder.More() {
		return in, ErrInput
	}
	return in, nil
}

func retryText(value any) (string, bool) {
	switch typed := value.(type) {
	case nil:
		return "", true
	case string:
		return waitSeconds(typed)
	case float64:
		if typed < 0 || typed > 86400 || typed != float64(int(typed)) {
			return "", false
		}
		return strconv.Itoa(int(typed)), true
	}
	return "", false
}

func (s *Sim) knob(r *http.Request, name string) error {
	if !contains([]string{"reset", "fail", "delay", "drop", "malformed", "usage"}, name) {
		return ErrUnsupported
	}
	in, err := decode(r)
	if err != nil {
		return err
	}
	switch name {
	case "reset":
		s.Reset()
		return nil
	case "fail":
		retry, valid := retryText(in.RetryAfter)
		if !valid {
			return ErrInput
		}
		return s.Fail(in.Endpoint, in.Status, retry, in.Count)
	case "delay":
		return s.Delay(in.Endpoint, in.Milliseconds, in.Count)
	case "drop":
		return s.Drop(in.Endpoint, in.Count)
	case "malformed":
		return s.Malformed(in.Endpoint, in.Kind, in.Count)
	}
	return s.Usage(in.Endpoint, TokenOverride{InputTokens: in.InputTokens, CachedTokens: in.CachedTokens, OutputTokens: in.OutputTokens})
}

func (s *Sim) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.Handle(PathDraft, s.model(EndpointDraft))
	mux.Handle(PathDecision, s.model(EndpointDecision))
	mux.Handle(PathCompatible, s.model(EndpointCompatible))
	mux.HandleFunc("GET "+PathControl+"state", func(w http.ResponseWriter, r *http.Request) {
		last := -1
		if raw := r.URL.Query().Get("last"); raw != "" {
			number, err := strconv.Atoi(raw)
			if err != nil || number < 0 {
				refuse(w, ErrInput)
				return
			}
			last = number
		}
		respond(w, http.StatusOK, s.State(last))
	})
	mux.HandleFunc("POST "+PathControl+"{knob}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("knob")
		if err := s.knob(r, name); err != nil {
			refuse(w, err)
			return
		}
		respond(w, http.StatusOK, map[string]string{"provider": "ai", "knob": name})
	})
	mux.HandleFunc("/__sim/", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusNotFound, map[string]string{"code": "NOT_FOUND"})
	})
	mux.HandleFunc("/", s.other)
	return mux
}
