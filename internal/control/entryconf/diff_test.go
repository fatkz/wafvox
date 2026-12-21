package entryconf

import (
	"strconv"
	"strings"
	"testing"
)

func applyUnified(t *testing.T, before, patch string) string {
	t.Helper()
	if patch == "" {
		return before
	}
	source := splitLines(before)
	rows := splitLines(patch)
	if len(rows) < 3 || !strings.HasPrefix(rows[0], "--- ") || !strings.HasPrefix(rows[1], "+++ ") {
		t.Fatalf("patch has no header: %q", patch)
	}
	out := []string{}
	cursor := 0
	for _, row := range rows[2:] {
		if strings.HasPrefix(row, "@@ -") {
			start, _, _ := strings.Cut(strings.TrimPrefix(row, "@@ -"), " ")
			first, length, counted := strings.Cut(start, ",")
			line, err := strconv.Atoi(first)
			if err != nil {
				t.Fatalf("hunk header is not readable: %q", row)
			}
			if counted && length == "0" {
				line++
			}
			for cursor < line-1 {
				out = append(out, source[cursor])
				cursor++
			}
			continue
		}
		switch row[0] {
		case ' ':
			if source[cursor] != row[1:] {
				t.Fatalf("context line %d does not match: %q and %q", cursor+1, source[cursor], row[1:])
			}
			out = append(out, source[cursor])
			cursor++
		case '-':
			if source[cursor] != row[1:] {
				t.Fatalf("removed line %d does not match: %q and %q", cursor+1, source[cursor], row[1:])
			}
			cursor++
		case '+':
			out = append(out, row[1:])
		default:
			t.Fatalf("unexpected patch row: %q", row)
		}
	}
	out = append(out, source[cursor:]...)
	return strings.Join(out, "\n") + "\n"
}

func TestUnifiedDiffOfTheSameDraftIsEmpty(t *testing.T) {
	text := sampleDraft(t, KindNginx, nil)
	if got := Unified("version 1", "version 2", text, text); got != "" {
		t.Fatalf("identical drafts produced a diff: %q", got)
	}
}

func TestUnifiedDiffShowsTheChangedLinesWithContext(t *testing.T) {
	before := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	after := "a\nb\nc\nd\nE\nf\ng\nh\ni\nj\nk\n"
	want := "--- version 1\n+++ version 2\n@@ -2,9 +2,10 @@\n b\n c\n d\n-e\n+E\n f\n g\n h\n i\n j\n+k\n"
	if got := Unified("version 1", "version 2", before, after); got != want {
		t.Fatalf("unexpected diff:\n%s\nwant:\n%s", got, want)
	}
	far := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\nm\nn\no\np\n"
	edited := "A\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\nm\nn\no\nP\n"
	want = "--- old\n+++ new\n@@ -1,4 +1,4 @@\n-a\n+A\n b\n c\n d\n@@ -13,4 +13,4 @@\n m\n n\n o\n-p\n+P\n"
	if got := Unified("old", "new", far, edited); got != want {
		t.Fatalf("unexpected two-hunk diff:\n%s\nwant:\n%s", got, want)
	}
	if got := Unified("none", "version 1", "", "a\nb\n"); got != "--- none\n+++ version 1\n@@ -0,0 +1,2 @@\n+a\n+b\n" {
		t.Fatalf("unexpected diff against an empty draft: %q", got)
	}
}

func TestUnifiedDiffBetweenDraftVersionsAppliesCleanly(t *testing.T) {
	changes := []func(*Settings){
		func(s *Settings) { s.ListenPort = 443 },
		func(s *Settings) { s.BodyLimitBytes = 8 << 20 },
		func(s *Settings) {
			s.Agents = append(s.Agents, AgentAddress{AgentID: "44444444-4444-4444-8444-444444444443", Address: "agent3:8444"})
		},
		func(s *Settings) { s.Agents = s.Agents[:1] },
		func(s *Settings) { s.TrustedProxies = nil },
		func(s *Settings) {
			s.TrustedProxies = []string{"10.0.0.0/8", "192.0.2.0/24"}
			s.ReadTimeoutSeconds = 90
		},
		func(s *Settings) {
			s.ListenAddress = "192.0.2.10"
			s.CertificateFile = "/etc/tls/new.crt"
			s.ConnectTimeoutSeconds = 4
		},
	}
	for _, kind := range Kinds {
		before := sampleDraft(t, kind, nil)
		for index, change := range changes {
			after := sampleDraft(t, kind, change)
			patch := Unified("version 1", "version 2", before, after)
			if patch == "" {
				t.Fatalf("%s change %d produced no diff", kind, index)
			}
			if got := applyUnified(t, before, patch); got != after {
				t.Fatalf("%s change %d: the diff does not lead from one version to the next:\n%s", kind, index, patch)
			}
			if got := applyUnified(t, after, Unified("version 2", "version 1", after, before)); got != before {
				t.Fatalf("%s change %d: the reverse diff does not lead back", kind, index)
			}
		}
	}
	patch := Unified("version 1", "version 2", sampleDraft(t, KindNginx, nil), sampleDraft(t, KindNginx, changes[0]))
	if !strings.Contains(patch, "\n-  listen 8443 ssl;\n+  listen 443 ssl;\n") || strings.Count(patch, "\n@@ ") != 1 {
		t.Fatalf("a listener change should be one small hunk:\n%s", patch)
	}
}
