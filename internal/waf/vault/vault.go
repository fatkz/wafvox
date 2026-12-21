package vault

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"wafcore/internal/waf"
)

const limit = 64 << 10

var reference = regexp.MustCompile(`\Aagent://secret/([a-z0-9_-]{1,64})\z`)

type Vault struct {
	dir string
}

func Open(dir string) (*Vault, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, errors.New("vault directory must be an absolute path")
	}
	clean := filepath.Clean(dir)
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, errors.New("vault directory cannot be read")
	}
	if !info.IsDir() {
		return nil, errors.New("vault path must be a real directory")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("vault directory must not be writable by group or others")
	}
	return &Vault{dir: clean}, nil
}

func (v *Vault) Resolve(ctx context.Context, ref string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, waf.Fail(waf.Temporary, "SECRET_LOOKUP_CANCELLED")
	}
	match := reference.FindStringSubmatch(ref)
	if match == nil {
		return nil, waf.Fail(waf.Rejected, "SECRET_REF_INVALID")
	}
	path := filepath.Join(v.dir, match[1])
	before, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, waf.Fail(waf.Auth, "SECRET_NOT_FOUND")
	}
	if err != nil {
		return nil, waf.Fail(waf.Auth, "SECRET_UNREADABLE")
	}
	if err := safe(before); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, waf.Fail(waf.Auth, "SECRET_UNREADABLE")
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return nil, waf.Fail(waf.Auth, "SECRET_UNREADABLE")
	}
	if !os.SameFile(before, after) {
		return nil, waf.Fail(waf.Auth, "SECRET_NOT_REGULAR")
	}
	if err := safe(after); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, waf.Fail(waf.Auth, "SECRET_UNREADABLE")
	}
	if len(data) > limit {
		return nil, waf.Fail(waf.Auth, "SECRET_TOO_LARGE")
	}
	data = bytes.TrimSuffix(data, []byte("\n"))
	data = bytes.TrimSuffix(data, []byte("\r"))
	if len(data) == 0 {
		return nil, waf.Fail(waf.Auth, "SECRET_EMPTY")
	}
	return data, nil
}

func safe(info fs.FileInfo) error {
	if !info.Mode().IsRegular() {
		return waf.Fail(waf.Auth, "SECRET_NOT_REGULAR")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return waf.Fail(waf.Auth, "SECRET_PERMISSIONS_OPEN")
	}
	if info.Size() > limit {
		return waf.Fail(waf.Auth, "SECRET_TOO_LARGE")
	}
	return nil
}
