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

const (
	maxKnobBytes = 8192
	jsonMedia    = "application/json; charset=utf-8"
)

type knobInput struct {
	Status       int    `json:"status"`
	Count        int    `json:"count"`
	Milliseconds int    `json:"milliseconds"`
	Location     string `json:"location"`
	Secret       string `json:"secret"`
}

var (
	knobs            = []string{"reset", "fail", "delay", "drop", "redirect", "secret"}
	textParameters   = []string{"location", "secret"}
	numberParameters = []string{"status", "count", "milliseconds"}
)

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", jsonMedia)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func refuse(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrUnsupported) {
		respond(w, http.StatusNotImplemented, map[string]string{"code": "KNOB_NOT_SUPPORTED"})
		return
	}
	respond(w, http.StatusBadRequest, map[string]string{"code": "BODY_INVALID"})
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

func (s *Sim) knob(r *http.Request, name string) error {
	if !contains(knobs, name) {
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
		return s.Fail(in.Status, in.Count)
	case "delay":
		return s.Delay(in.Milliseconds, in.Count)
	case "drop":
		return s.Drop(in.Count)
	case "redirect":
		return s.Redirect(in.Location, in.Status, in.Count)
	}
	return s.SetSecret(in.Secret)
}

func (s *Sim) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc(PathHook, s.receive)
	mux.HandleFunc(PathHook+"/", s.receive)
	mux.HandleFunc(PathSlack, s.chat(ProviderSlack))
	mux.HandleFunc(PathTeams, s.chat(ProviderTeams))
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
		respond(w, http.StatusOK, map[string]string{"receiver": "hook", "knob": name})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusNotFound, map[string]string{"code": "NOT_FOUND"})
	})
	return mux
}
