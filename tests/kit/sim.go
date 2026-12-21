package kit

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

type SimVariant struct {
	Endpoint string          `json:"endpoint"`
	Template json.RawMessage `json:"template"`
}

type SimEntry struct {
	Provider   string                `json:"provider"`
	Settings   map[string]string     `json:"settings"`
	Endpoint   string                `json:"endpoint"`
	Template   json.RawMessage       `json:"template"`
	RouteScope bool                  `json:"route_scope"`
	Evidence   string                `json:"evidence"`
	Async      bool                  `json:"async"`
	Variants   map[string]SimVariant `json:"variants"`
}

type SimMember struct {
	Address   string `json:"address"`
	Marker    string `json:"marker"`
	RemoteRef string `json:"remote_ref"`
	Owner     string `json:"owner"`
}

type SimSnapshot struct {
	Members     []SimMember `json:"members"`
	Writes      int         `json:"writes"`
	Calls       int         `json:"calls"`
	FeedVersion *int64      `json:"feed_version"`
}

func simCall(t testing.TB, method, path string, body any) Reply {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		Infra(t, err, "simulator request")
		reader = bytes.NewReader(data)
	}
	req := Request(t, method, Env(t, "WAFSIM_URL")+path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return Do(t, Client(TLS(t, "wafsim", false)), req)
}

func SimManifest(t testing.TB) map[string]SimEntry {
	t.Helper()
	reply := simCall(t, http.MethodGet, "/__sim/manifest", nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("%s could not read the simulator manifest: %d %s", marker, reply.Status, reply.Body)
	}
	out := map[string]SimEntry{}
	JSON(t, reply, &out)
	return out
}

func SimState(t testing.TB, provider string) SimSnapshot {
	t.Helper()
	reply := simCall(t, http.MethodGet, "/__sim/"+provider+"/state", nil)
	if reply.Status != http.StatusOK {
		t.Fatalf("%s could not read the simulator state (%s): %d %s", marker, provider, reply.Status, reply.Body)
	}
	var out SimSnapshot
	JSON(t, reply, &out)
	return out
}

func SimTry(t testing.TB, provider, knob string, body any) Reply {
	t.Helper()
	return simCall(t, http.MethodPost, "/__sim/"+provider+"/"+knob, body)
}

func SimKnob(t testing.TB, provider, knob string, body any) {
	t.Helper()
	if reply := SimTry(t, provider, knob, body); reply.Status != http.StatusOK {
		t.Fatalf("%s could not apply the simulator knob (%s/%s): %d %s", marker, provider, knob, reply.Status, reply.Body)
	}
}

func SimReset(t testing.TB, provider string) {
	t.Helper()
	SimKnob(t, provider, "reset", nil)
}
