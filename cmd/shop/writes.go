package main

import (
	"encoding/json"
	"net/http"
	"sync"
)

type writeTracker struct {
	mu        sync.Mutex
	processed map[string]int
}

func newWriteTracker() *writeTracker {
	return &writeTracker{processed: map[string]int{}}
}

func (w *writeTracker) reset() {
	w.mu.Lock()
	w.processed = map[string]int{}
	w.mu.Unlock()
}

func (w *writeTracker) handle(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		WriteID string `json:"write_id"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || in.WriteID == "" {
		writeJSON(rw, http.StatusBadRequest, map[string]string{"error": "write_id is required"})
		return
	}
	w.mu.Lock()
	w.processed[in.WriteID]++
	w.mu.Unlock()
	writeJSON(rw, http.StatusAccepted, map[string]string{"write_id": in.WriteID, "status": "processed"})
}

func (w *writeTracker) snapshot() map[string]any {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := 0
	duplicates := 0
	ids := make(map[string]int, len(w.processed))
	for id, count := range w.processed {
		total += count
		if count > 1 {
			duplicates++
		}
		ids[id] = count
	}
	return map[string]any{"total": total, "unique": len(ids), "duplicates": duplicates, "ids": ids}
}
