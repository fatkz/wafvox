package kit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type ShopUpload struct {
	Field    string `json:"field"`
	Filename string `json:"filename"`
	Type     string `json:"type"`
	Bytes    int    `json:"bytes"`
	SHA256   string `json:"sha256"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
	Format   string `json:"format"`
	Title    string `json:"title"`
}

func ShopUploads(t testing.TB) []ShopUpload {
	t.Helper()
	reply := Do(t, hooksClient(t), Request(t, http.MethodGet, Env(t, "SHOP_HOOKS_URL")+"/__test/uploads", nil))
	if reply.Status != http.StatusOK {
		t.Fatalf("%s could not read the uploads seen by the origin, status %d", marker, reply.Status)
	}
	var page struct {
		Uploads []ShopUpload `json:"uploads"`
	}
	JSON(t, reply, &page)
	return page.Uploads
}

func ShopLastUpload(t testing.TB) []byte {
	t.Helper()
	reply := Do(t, hooksClient(t), Request(t, http.MethodGet, Env(t, "SHOP_HOOKS_URL")+"/__test/uploads/last", nil))
	if reply.Status != http.StatusOK {
		t.Fatalf("the origin holds no upload, status %d", reply.Status)
	}
	return reply.Body
}

func ShopAccount(t testing.TB, mode, private string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"mode": mode, "marker": private})
	req := Request(t, http.MethodPost, Env(t, "SHOP_HOOKS_URL")+"/__test/account", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if reply := Do(t, hooksClient(t), req); reply.Status != http.StatusNoContent {
		t.Fatalf("%s could not switch the origin account answer, status %d", marker, reply.Status)
	}
}

func AgentGauge(t testing.TB, name string) float64 {
	t.Helper()
	client := adminClient(t)
	total := 0.0
	reached := 0
	for _, base := range adminURLs(t) {
		resp, err := client.Do(Request(t, http.MethodGet, base+"/metrics", nil))
		if err != nil {
			continue
		}
		reached++
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		for _, line := range strings.Split(string(body), "\n") {
			if !strings.HasPrefix(line, name+" ") {
				continue
			}
			var number float64
			if _, err := fmt.Sscanf(strings.TrimPrefix(line, name+" "), "%g", &number); err == nil {
				total += number
			}
		}
	}
	if reached == 0 {
		t.Fatalf("%s no agent admin endpoint was reachable", marker)
	}
	return total
}
