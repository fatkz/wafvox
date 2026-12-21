package kit

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"

	"wafcore/tests/cmd/aisim/sim"
)

func modelSimCall(t testing.TB, method, path string, body any) Reply {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		Infra(t, err, "model simulator request")
		reader = bytes.NewReader(data)
	}
	req := Request(t, method, Env(t, "AISIM_URL")+path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return Do(t, Client(TLS(t, "aisim", false)), req)
}

func ModelSimState(t testing.TB, last int) sim.State {
	t.Helper()
	reply := modelSimCall(t, http.MethodGet, sim.PathControl+"state?last="+strconv.Itoa(last), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("%s could not read the model simulator state: %d %s", marker, reply.Status, reply.Body)
	}
	var state sim.State
	Infra(t, json.Unmarshal(reply.Body, &state), "model simulator state")
	return state
}

func ModelSimKnob(t testing.TB, knob string, body any) {
	t.Helper()
	if body == nil {
		body = map[string]any{}
	}
	reply := modelSimCall(t, http.MethodPost, sim.PathControl+knob, body)
	if reply.Status/100 != 2 {
		t.Fatalf("%s model simulator knob %s failed: %d %s", marker, knob, reply.Status, reply.Body)
	}
}

func ModelSimReset(t testing.TB) {
	t.Helper()
	ModelSimKnob(t, "reset", nil)
}
