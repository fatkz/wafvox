package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"wafcore/internal/agentlink"
	"wafcore/internal/gateway"
)

func TestUnseenLimits(t *testing.T) {
	values := map[string]string{}
	getenv := func(key string) string { return values[key] }
	got, enabled, err := unseenLimits(getenv)
	if err != nil || !enabled || got.every != time.Minute || got.queue != gateway.DefaultUnseenQueue || got.templates != gateway.DefaultUnseenTemplates {
		t.Fatalf("unexpected defaults: %+v %v %v", got, enabled, err)
	}
	values["AGENT_UNSEEN_INTERVAL"] = "off"
	if _, enabled, err := unseenLimits(getenv); err != nil || enabled {
		t.Fatalf("off must disable the collection: %v %v", enabled, err)
	}
	values["AGENT_UNSEEN_INTERVAL"], values["AGENT_UNSEEN_QUEUE"], values["AGENT_UNSEEN_BATCH"] = "30s", "64", "100"
	got, enabled, err = unseenLimits(getenv)
	if err != nil || !enabled || got.every != 30*time.Second || got.queue != 64 || got.templates != 100 {
		t.Fatalf("settings not applied: %+v %v %v", got, enabled, err)
	}
	for key, bad := range map[string]string{"AGENT_UNSEEN_INTERVAL": "1s", "AGENT_UNSEEN_QUEUE": "0", "AGENT_UNSEEN_BATCH": "501"} {
		saved := values[key]
		values[key] = bad
		if _, _, err := unseenLimits(getenv); err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("%s=%s should be refused naming the setting: %v", key, bad, err)
		}
		values[key] = saved
	}
	if shipper, collector, err := unseenFor(&bytes.Buffer{}, agentlink.Link{}, false, func(string) string { return "" }); shipper != nil || collector != nil || err != nil {
		t.Fatal("an agent without a control plane must not collect shapes")
	}
}

func TestUnseenChunksStayUnderTheControlPlaneBodyLimit(t *testing.T) {
	fields := []gateway.UnseenField{}
	for index := range 24 {
		fields = append(fields, gateway.UnseenField{Name: strings.Repeat("f", 60) + string(rune('a'+index)), Kind: "word", Length: 16, Values: []string{"alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "theta"}, Seen: 3})
	}
	batch := gateway.UnseenBatch{Dropped: 4, Skipped: 2}
	for index := range 500 {
		batch.Shapes = append(batch.Shapes, gateway.UnseenShape{Method: "GET", Path: "/p/" + strings.Repeat("x", 1+index%60), Hits: 3, Query: fields})
	}
	chunks := unseenChunks(batch)
	if len(chunks) != maxUnseenChunks {
		t.Fatalf("expected the round to be cut at %d chunks, got %d", maxUnseenChunks, len(chunks))
	}
	kept := 0
	for index, chunk := range chunks {
		encoded, err := json.Marshal(chunk)
		if err != nil || len(encoded) > 64<<10 {
			t.Fatalf("chunk %d is %d bytes, above the control plane limit", index, len(encoded))
		}
		if index > 0 && (chunk.Dropped != 0 || chunk.Overflow != 0 || chunk.Skipped != 0) {
			t.Fatalf("counters must be sent once: %+v", chunk)
		}
		kept += len(chunk.Shapes)
	}
	if chunks[0].Dropped != 4 || chunks[0].Skipped != 2 || chunks[0].Overflow != uint64(3*(500-kept)) {
		t.Fatalf("cut shapes should be counted as overflow: kept %d, first %+v", kept, chunks[0].Overflow)
	}
	if single := unseenChunks(gateway.UnseenBatch{Dropped: 1}); len(single) != 1 || single[0].Dropped != 1 || single[0].Shapes == nil {
		t.Fatalf("a counter-only round is one chunk with an empty shape list: %+v", single)
	}
}

func TestUnseenFlushReportsDropsAndSkipsEmptyRounds(t *testing.T) {
	var out bytes.Buffer
	var sent []gateway.UnseenBatch
	s := &unseenShipper{collector: gateway.NewUnseen(4, 10), every: time.Minute, out: &out, send: func(_ context.Context, batch gateway.UnseenBatch) error {
		sent = append(sent, batch)
		return errors.New("control plane unavailable")
	}}
	s.flush(context.Background())
	if len(sent) != 0 {
		t.Fatal("an empty round must not call the control plane")
	}
	for _, path := range []string{"/a", "/b", "/c", "/d", "/e"} {
		s.collector.Offer("GET", path, "", "", 0)
	}
	s.flush(context.Background())
	if len(sent) != 1 || sent[0].Dropped != 1 || !strings.Contains(out.String(), "could not be delivered") {
		t.Fatalf("the round should carry the dropped count and log the failure: %+v %q", sent, out.String())
	}
	s.flush(context.Background())
	if len(sent) != 1 {
		t.Fatal("a delivered drop count must not be sent twice")
	}
}
