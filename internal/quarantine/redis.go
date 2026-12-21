package quarantine

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

type RedisMeta struct {
	client redis.UniversalClient
}

func NewRedisMeta(client redis.UniversalClient) *RedisMeta {
	return &RedisMeta{client: client}
}

func metaKey(scope, id string) string {
	return "waf:upload:{" + scope + "}:" + id
}

func (m *RedisMeta) Save(ctx context.Context, scope string, job Job, until time.Time) error {
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	ttl := time.Until(until)
	if ttl < time.Second {
		ttl = time.Second
	}
	return m.client.Set(ctx, metaKey(scope, job.ID), data, ttl).Err()
}

func (m *RedisMeta) Load(ctx context.Context, scope, id string) (Job, bool, error) {
	data, err := m.client.Get(ctx, metaKey(scope, id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return Job{}, false, nil
	}
	if err != nil {
		return Job{}, false, err
	}
	var job Job
	if err := json.Unmarshal(data, &job); err != nil {
		return Job{}, false, err
	}
	return job, true, nil
}

func (m *RedisMeta) Delete(ctx context.Context, scope, id string) error {
	return m.client.Del(ctx, metaKey(scope, id)).Err()
}
