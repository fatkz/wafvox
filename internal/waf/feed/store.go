package feed

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"wafcore/internal/waf"
)

const (
	MaxEntries = 50000
	Tombstones = 4096

	retention = 400 * 24 * time.Hour
)

var (
	ErrFull  = errors.New("list reached the member limit")
	errReply = errors.New("unexpected store response")
)

type Space struct {
	Tenant      string
	Environment string
}

type Snapshot struct {
	Version     int64
	PublishedAt time.Time
	Entries     []waf.FeedEntry
}

type Store interface {
	Create(ctx context.Context, space Space, feedID string, now time.Time) (int64, error)
	Put(ctx context.Context, space Space, feedID string, ip netip.Addr, marker string, now time.Time, limit int) (int64, error)
	Drop(ctx context.Context, space Space, feedID string, ip netip.Addr, now time.Time) (int64, error)
	Snapshot(ctx context.Context, space Space, feedID string) (Snapshot, error)
	Gone(ctx context.Context, space Space, feedID string, ip netip.Addr) (int64, error)
	Fetched(ctx context.Context, space Space, feedID string, fetch waf.FeedFetch) error
	Fetches(ctx context.Context, space Space, feedID string) ([]waf.FeedFetch, error)
}

const hexDigits = "0123456789ABCDEF"

func escape(value string) string {
	const special = "%/{}"
	if !strings.ContainsAny(value, special) {
		return value
	}
	var b strings.Builder
	b.Grow(len(value) + 8)
	for i := range len(value) {
		c := value[i]
		if strings.IndexByte(special, c) < 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&15])
	}
	return b.String()
}

func prefix(space Space) string {
	return "wf:{" + escape(space.Tenant) + "/" + escape(space.Environment) + "}:"
}
