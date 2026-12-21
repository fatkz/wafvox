package kit

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"

	hook "wafcore/tests/cmd/hooksim/sim"
)

func hookSimCall(t testing.TB, method, path string, body any) Reply {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		Infra(t, err, "webhook receiver request")
		reader = bytes.NewReader(data)
	}
	req := Request(t, method, Env(t, "HOOKSIM_URL")+path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return Do(t, Client(TLS(t, "hooksim", false)), req)
}

func HookSimState(t testing.TB, last int) hook.State {
	t.Helper()
	reply := hookSimCall(t, http.MethodGet, hook.PathControl+"state?last="+strconv.Itoa(last), nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("%s could not read the webhook receiver state: %d %s", marker, reply.Status, reply.Body)
	}
	var state hook.State
	Infra(t, json.Unmarshal(reply.Body, &state), "webhook receiver state")
	return state
}

func HookSimKnob(t testing.TB, knob string, body any) {
	t.Helper()
	if body == nil {
		body = map[string]any{}
	}
	reply := hookSimCall(t, http.MethodPost, hook.PathControl+knob, body)
	if reply.Status/100 != 2 {
		t.Fatalf("%s webhook receiver knob %s failed: %d %s", marker, knob, reply.Status, reply.Body)
	}
}

func HookSimReset(t testing.TB) {
	t.Helper()
	HookSimKnob(t, "reset", nil)
}

func HookSimURL(t testing.TB) string {
	t.Helper()
	return Env(t, "HOOKSIM_URL") + hook.PathHook
}
