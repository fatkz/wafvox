package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"version"}, &out); code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if !strings.Contains(out.String(), " "+component+" ") {
		t.Fatalf("component name missing: %q", out.String())
	}
}

func TestUnknownCommandFails(t *testing.T) {
	var out bytes.Buffer
	if code := run([]string{"unknown"}, &out); code != 2 {
		t.Fatalf("exit code %d", code)
	}
}
