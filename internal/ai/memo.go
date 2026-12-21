package ai

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"time"
)

type MemoConfig struct {
	Capacity int
	TTL      time.Duration
}

type memoEntry struct {
	key     [32]byte
	scores  map[string]float64
	model   string
	expires time.Time
}

type memoClassifier struct {
	inner Classifier
	cfg   MemoConfig
	clock Clock
	mu    sync.Mutex
	order *list.List
	items map[[32]byte]*list.Element
}

func NewMemoClassifier(inner Classifier, cfg MemoConfig, clock Clock) Classifier {
	if clock == nil {
		clock = SystemClock()
	}
	if cfg.Capacity < 1 {
		cfg.Capacity = 1024
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 10 * time.Minute
	}
	return &memoClassifier{inner: inner, cfg: cfg, clock: clock, order: list.New(), items: map[[32]byte]*list.Element{}}
}

func memoKey(req ClassifyRequest) [32]byte {
	encoded, _ := json.Marshal(struct {
		Endpoint  EndpointContext
		Field     FieldContext
		Value     string
		Questions []Question
	}{req.Endpoint, req.Field, req.Value.Text(), req.Questions})
	return sha256.Sum256(encoded)
}

func copyScores(scores map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(scores))
	for name, score := range scores {
		out[name] = score
	}
	return out
}

func (m *memoClassifier) Classify(ctx context.Context, req ClassifyRequest) (Classification, error) {
	key := memoKey(req)
	now := m.clock.Now()
	m.mu.Lock()
	if element, ok := m.items[key]; ok {
		entry := element.Value.(*memoEntry)
		if now.Before(entry.expires) {
			m.order.MoveToFront(element)
			result := Classification{Scores: copyScores(entry.scores), Usage: Usage{Provider: "memo", Model: entry.model, FromMemo: true}}
			m.mu.Unlock()
			return result, nil
		}
		m.order.Remove(element)
		delete(m.items, key)
	}
	m.mu.Unlock()
	result, err := m.inner.Classify(ctx, req)
	if err != nil {
		return result, err
	}
	m.mu.Lock()
	if element, ok := m.items[key]; ok {
		m.order.Remove(element)
	}
	m.items[key] = m.order.PushFront(&memoEntry{key: key, scores: copyScores(result.Scores), model: result.Usage.Model, expires: now.Add(m.cfg.TTL)})
	for m.order.Len() > m.cfg.Capacity {
		oldest := m.order.Back()
		m.order.Remove(oldest)
		delete(m.items, oldest.Value.(*memoEntry).key)
	}
	m.mu.Unlock()
	return result, nil
}
