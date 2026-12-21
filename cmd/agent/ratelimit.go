package main

import "wafcore/internal/ratelimit"

func rateLimits(stores *backing) *ratelimit.Guarded {
	cfg := ratelimit.Config{Local: ratelimit.NewMemory(ratelimit.DefaultCapacity)}
	if stores.client != nil {
		cfg.Shared = ratelimit.NewStore(stores.client)
	}
	return ratelimit.New(cfg)
}
