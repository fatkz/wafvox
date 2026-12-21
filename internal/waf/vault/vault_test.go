package vault

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wafcore/internal/waf"
)

func open(t *testing.T) (*Vault, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("vault directory could not be prepared: %v", err)
	}
	v, err := Open(dir)
	if err != nil {
		t.Fatalf("vault could not be opened: %v", err)
	}
	return v, dir
}

func put(t *testing.T, dir, name, content string, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("secret file could not be written: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("secret file permission could not be set: %v", err)
	}
}

func TestResolveReadsSecretAndTrimsOneTrailingNewline(t *testing.T) {
	v, dir := open(t)
	put(t, dir, "custom-waf-demo", "s3cr3t-value\n", 0o600)
	put(t, dir, "windows_line", "abc\r\n", 0o400)
	put(t, dir, "two-lines", "abc\n\n", 0o600)
	var secrets waf.Secrets = v
	got, err := secrets.Resolve(context.Background(), "agent://secret/custom-waf-demo")
	if err != nil || string(got) != "s3cr3t-value" {
		t.Fatalf("secret could not be read: %q %v", got, err)
	}
	if got, err := v.Resolve(context.Background(), "agent://secret/windows_line"); err != nil || string(got) != "abc" {
		t.Fatalf("line break was not trimmed: %q %v", got, err)
	}
	if got, err := v.Resolve(context.Background(), "agent://secret/two-lines"); err != nil || string(got) != "abc\n" {
		t.Fatalf("only the final line break must be trimmed: %q %v", got, err)
	}
}

func TestResolveSeesRotationWithoutRestart(t *testing.T) {
	v, dir := open(t)
	put(t, dir, "rotating", "first\n", 0o600)
	if got, _ := v.Resolve(context.Background(), "agent://secret/rotating"); string(got) != "first" {
		t.Fatalf("first value could not be read: %q", got)
	}
	put(t, dir, "rotating", "second\n", 0o600)
	if got, _ := v.Resolve(context.Background(), "agent://secret/rotating"); string(got) != "second" {
		t.Fatalf("rotated value must be seen without a restart: %q", got)
	}
}

func TestResolveRefusesBadReferencesBeforeTouchingDisk(t *testing.T) {
	v, dir := open(t)
	outside := filepath.Join(filepath.Dir(dir), "outside-secret")
	if err := os.WriteFile(outside, []byte("leak"), 0o600); err != nil {
		t.Fatalf("outside file could not be written: %v", err)
	}
	t.Cleanup(func() { os.Remove(outside) })
	put(t, dir, "ok", "value", 0o600)
	for _, ref := range []string{
		"", "ok", "agent://secret/", "agent://secret/../outside-secret", "agent://secret/..", "agent://secret/.",
		"agent://secret/a/b", "agent://secret/OK", "agent://secret/ok\n", "agent://secret/ok\x00", "agent://secret/ok ",
		"agent://secret/" + strings.Repeat("a", 65), "agent://secrets/ok", "AGENT://secret/ok", "agent://secret/ok?x=1",
		"agent://secret/%2e%2e", "agent://secret/ok/", "file:///etc/passwd", "agent://secret/a.b",
	} {
		got, err := v.Resolve(context.Background(), ref)
		if err == nil || got != nil {
			t.Fatalf("invalid reference was accepted: %q", ref)
		}
		if waf.CodeOf(err) != "SECRET_REF_INVALID" || waf.KindOf(err) != waf.Rejected {
			t.Fatalf("unexpected code for an invalid reference: %q %v", ref, err)
		}
	}
}

func TestResolveUnknownSecretHasStableCodeAndNoPath(t *testing.T) {
	v, dir := open(t)
	_, err := v.Resolve(context.Background(), "agent://secret/missing")
	if waf.CodeOf(err) != "SECRET_NOT_FOUND" || waf.KindOf(err) != waf.Auth {
		t.Fatalf("unexpected code for a missing secret: %v", err)
	}
	if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "missing") || strings.Contains(err.Error(), string(filepath.Separator)) {
		t.Fatalf("error message leaks a path or a name: %q", err.Error())
	}
}

func TestResolveRefusesUnsafeFiles(t *testing.T) {
	v, dir := open(t)
	put(t, dir, "target", "real-secret", 0o600)
	if err := os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, "link")); err != nil {
		t.Fatalf("symbolic link could not be created: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o700); err != nil {
		t.Fatalf("directory could not be created: %v", err)
	}
	put(t, dir, "group", "x", 0o640)
	put(t, dir, "world", "x", 0o604)
	put(t, dir, "groupwrite", "x", 0o620)
	put(t, dir, "empty", "", 0o600)
	put(t, dir, "onlynewline", "\n", 0o600)
	put(t, dir, "big", strings.Repeat("a", 64<<10+1), 0o600)
	put(t, dir, "limit", strings.Repeat("a", 64<<10), 0o600)
	for name, code := range map[string]string{
		"link": "SECRET_NOT_REGULAR", "folder": "SECRET_NOT_REGULAR", "group": "SECRET_PERMISSIONS_OPEN",
		"world": "SECRET_PERMISSIONS_OPEN", "groupwrite": "SECRET_PERMISSIONS_OPEN", "empty": "SECRET_EMPTY",
		"onlynewline": "SECRET_EMPTY", "big": "SECRET_TOO_LARGE",
	} {
		got, err := v.Resolve(context.Background(), "agent://secret/"+name)
		if got != nil || waf.CodeOf(err) != code {
			t.Fatalf("%[2]s was expected for %[1]s: %[3]v", name, code, err)
		}
		if strings.Contains(err.Error(), "real-secret") || strings.Contains(err.Error(), dir) {
			t.Fatalf("error message leaks a secret value or a path: %q", err.Error())
		}
	}
	if got, err := v.Resolve(context.Background(), "agent://secret/limit"); err != nil || len(got) != 64<<10 {
		t.Fatalf("file at the limit must be read: %d %v", len(got), err)
	}
}

func TestResolveHonoursCancelledContext(t *testing.T) {
	v, dir := open(t)
	put(t, dir, "ok", "value", 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := v.Resolve(ctx, "agent://secret/ok"); err == nil || got != nil {
		t.Fatalf("cancelled context was ignored")
	}
}

func TestOpenRefusesUnsafeDirectories(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("file could not be written: %v", err)
	}
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatalf("directory could not be created: %v", err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatalf("symbolic link could not be created: %v", err)
	}
	shared := filepath.Join(base, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatalf("directory could not be created: %v", err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatalf("permission could not be set: %v", err)
	}
	for _, dir := range []string{"", "relative/dir", file, link, shared, filepath.Join(base, "absent")} {
		v, err := Open(dir)
		if err == nil || v != nil {
			t.Fatalf("insecure vault directory was accepted: %q", dir)
		}
		if dir != "" && strings.Contains(err.Error(), dir) {
			t.Fatalf("error message leaks the path: %q", err.Error())
		}
	}
	if _, err := Open(real); err != nil {
		t.Fatalf("secure directory was rejected: %v", err)
	}
}

func TestTenantsDoNotShareSecrets(t *testing.T) {
	a, dirA := open(t)
	b, dirB := open(t)
	put(t, dirA, "api-token", "tenant-a-token", 0o600)
	put(t, dirB, "api-token", "tenant-b-token", 0o600)
	put(t, dirA, "only-a", "tenant-a-only", 0o600)
	gotA, _ := a.Resolve(context.Background(), "agent://secret/api-token")
	gotB, _ := b.Resolve(context.Background(), "agent://secret/api-token")
	if string(gotA) != "tenant-a-token" || string(gotB) != "tenant-b-token" || bytes.Equal(gotA, gotB) {
		t.Fatalf("secrets with the same name were mixed up between tenants: %q %q", gotA, gotB)
	}
	if got, err := b.Resolve(context.Background(), "agent://secret/only-a"); got != nil || waf.CodeOf(err) != "SECRET_NOT_FOUND" {
		t.Fatalf("tenant B was able to read vault A: %v", err)
	}
}

func TestResolveLeavesNoCopyOnDisk(t *testing.T) {
	v, dir := open(t)
	put(t, dir, "ok", "value", 0o600)
	for range 3 {
		if _, err := v.Resolve(context.Background(), "agent://secret/ok"); err != nil {
			t.Fatalf("secret could not be read: %v", err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "ok" {
		t.Fatalf("vault directory contains an unexpected file: %v %v", entries, err)
	}
}
