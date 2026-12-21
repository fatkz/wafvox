package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"wafcore/internal/decisionapi"
	"wafcore/internal/gateway"
	"wafcore/internal/quarantine"
	"wafcore/internal/sandbox"
)

const imageWorker = "imagework"

func bounded(key, fallback string, low, high int) (int, error) {
	value, err := strconv.Atoi(env(key, fallback))
	if err != nil || value < low || value > high {
		return 0, fmt.Errorf("%s is invalid, expected a number between %d and %d", key, low, high)
	}
	return value, nil
}

func uploads(out io.Writer, scope decisionapi.Scope, stores *backing, clock *shiftedClock) (*gateway.Uploads, error) {
	if env("AGENT_UPLOADS", "on") == "off" {
		return nil, nil
	}
	self, err := os.Executable()
	if err != nil {
		return nil, errors.New("agent binary path could not be resolved for the image worker")
	}
	timeout, err := time.ParseDuration(env("AGENT_IMAGE_TIMEOUT", "15s"))
	if err != nil || timeout < 100*time.Millisecond || timeout > 2*time.Minute {
		return nil, errors.New("AGENT_IMAGE_TIMEOUT is invalid, expected a duration between 100ms and 2m")
	}
	memory, err := bounded("AGENT_IMAGE_MEMORY_MB", "768", 32, 16384)
	if err != nil {
		return nil, err
	}
	cpu, err := bounded("AGENT_IMAGE_CPU_SECONDS", "10", 1, 600)
	if err != nil {
		return nil, err
	}
	parallel, err := bounded("AGENT_IMAGE_PARALLEL", "2", 1, 64)
	if err != nil {
		return nil, err
	}
	jobs, err := bounded("AGENT_QUARANTINE_JOBS", "64", 1, 4096)
	if err != nil {
		return nil, err
	}
	size, err := bounded("AGENT_QUARANTINE_MB", "256", 1, 65536)
	if err != nil {
		return nil, err
	}
	runner, err := sandbox.New(sandbox.Config{Command: []string{self, imageWorker}, Timeout: timeout, MemoryBytes: uint64(memory) << 20, CPUSeconds: uint64(cpu), Parallel: parallel})
	if err != nil {
		return nil, err
	}
	result := &gateway.Uploads{Sanitizer: runner, Workers: parallel, Backlog: jobs}
	var meta quarantine.Meta = quarantine.NewMemoryMeta()
	if stores.client != nil {
		meta = quarantine.NewRedisMeta(stores.client)
	}
	dir := env("AGENT_QUARANTINE_DIR", filepath.Join(stateDir(), "quarantine"))
	store, err := quarantine.Open(quarantine.Config{Dir: dir, Scope: scope.Tenant + "/" + scope.Environment, Meta: meta, Now: clock.Now, MaxJobs: jobs, MaxBytes: int64(size) << 20})
	if err != nil {
		fmt.Fprintln(out, "upload quarantine is unavailable, large uploads are processed in line:", err)
		return result, nil
	}
	result.Store = store
	return result, nil
}

func withheld(out io.Writer) func(gateway.Record) {
	return func(rec gateway.Record) {
		fmt.Fprintf(out, "response withheld: route %s, reason %s, field %q, request %s\n", rec.RouteID, rec.ResponseReason, rec.ResponseField, rec.RequestID)
	}
}
