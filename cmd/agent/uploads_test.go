package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"wafcore/internal/decisionapi"
)

func TestUploadSettingsHaveSafeDefaultsAndRefuseInvalidValues(t *testing.T) {
	scope := decisionapi.Scope{Tenant: "demo", Environment: "test"}
	t.Setenv("AGENT_STATE_DIR", t.TempDir())
	var out bytes.Buffer
	files, err := uploads(&out, scope, &backing{}, &shiftedClock{})
	if err != nil || files == nil || files.Sanitizer == nil || files.Store == nil || files.Workers != 2 || files.Backlog != 64 {
		t.Fatalf("defaults: %+v %v", files, err)
	}
	if jobs, size := files.Store.Stats(); jobs != 0 || size != 0 || files.Store.Files() != 0 {
		t.Fatalf("fresh quarantine is not empty: %d %d", jobs, size)
	}
	t.Setenv("AGENT_UPLOADS", "off")
	if files, err := uploads(&out, scope, &backing{}, &shiftedClock{}); err != nil || files != nil {
		t.Fatalf("uploads were not switched off: %+v %v", files, err)
	}
	t.Setenv("AGENT_UPLOADS", "on")
	for key, value := range map[string]string{
		"AGENT_IMAGE_TIMEOUT":     "50ms",
		"AGENT_IMAGE_MEMORY_MB":   "8",
		"AGENT_IMAGE_CPU_SECONDS": "0",
		"AGENT_IMAGE_PARALLEL":    "many",
		"AGENT_QUARANTINE_JOBS":   "0",
		"AGENT_QUARANTINE_MB":     "-1",
	} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := uploads(&out, scope, &backing{}, &shiftedClock{}); err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("%s=%s was accepted: %v", key, value, err)
			}
		})
	}
}

func TestUnusableQuarantineFallsBackToInlineProcessing(t *testing.T) {
	scope := decisionapi.Scope{Tenant: "demo", Environment: "test"}
	t.Setenv("AGENT_QUARANTINE_DIR", filepath.Join("relative", "path"))
	var out bytes.Buffer
	files, err := uploads(&out, scope, &backing{}, &shiftedClock{})
	if err != nil || files == nil || files.Sanitizer == nil || files.Store != nil {
		t.Fatalf("fallback: %+v %v", files, err)
	}
	if !strings.Contains(out.String(), "upload quarantine is unavailable") {
		t.Fatalf("fallback was not logged: %q", out.String())
	}
}
