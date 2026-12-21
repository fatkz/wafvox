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

func TestQuotaListIsParsedStrictly(t *testing.T) {
	quotas, err := parseQuotas(" adapter=250 , tester-limited=5 ")
	if err != nil || len(quotas) != 2 || quotas["adapter"] != 250 || quotas["tester-limited"] != 5 {
		t.Fatalf("quota list: %v %v", quotas, err)
	}
	if empty, err := parseQuotas(""); err != nil || len(empty) != 0 {
		t.Fatalf("empty list: %v %v", empty, err)
	}
	for _, bad := range []string{"adapter", "adapter=", "=5", "adapter=zero", "adapter=0", "adapter=-1"} {
		if _, err := parseQuotas(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
