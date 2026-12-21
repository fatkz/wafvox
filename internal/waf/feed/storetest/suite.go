package storetest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wafcore/internal/waf"
	"wafcore/internal/waf/feed"
)

type Harness struct {
	Store  feed.Store
	Unique func(prefix string) string
	Reopen func() feed.Store
}

const list = "block_list"

var (
	epoch = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	first = netip.MustParseAddr("192.0.2.25")
	sixth = netip.MustParseAddr("2001:db8::1")
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func Run(t *testing.T, h Harness) {
	t.Run("version and digest", func(t *testing.T) { versionCase(t, h) })
	t.Run("explicit creation", func(t *testing.T) { createCase(t, h) })
	t.Run("member limit", func(t *testing.T) { limitCase(t, h) })
	t.Run("two-publisher race", func(t *testing.T) { raceCase(t, h) })
	t.Run("gapless store versions", func(t *testing.T) { gaplessCase(t, h) })
	t.Run("restart", func(t *testing.T) { restartCase(t, h) })
	t.Run("isolation", func(t *testing.T) { isolationCase(t, h) })
	t.Run("download record", func(t *testing.T) { fetchCase(t, h) })
	t.Run("removal trace", func(t *testing.T) { goneCase(t, h) })
	t.Run("removal trace limit", func(t *testing.T) { graveCase(t, h) })
	t.Run("time and name escaping", func(t *testing.T) { shapeCase(t, h) })
}

type kit struct {
	t      *testing.T
	clock  *clock
	space  feed.Space
	stores [2]feed.Store
	pubs   [2]*feed.Publisher
}

func newKit(t *testing.T, h Harness) *kit {
	t.Helper()
	k := &kit{t: t, clock: &clock{now: epoch}, space: feed.Space{Tenant: h.Unique("tenant"), Environment: h.Unique("environment")}}
	k.stores = [2]feed.Store{h.Store, h.Store}
	if h.Reopen != nil {
		k.stores[1] = h.Reopen()
	}
	for i, store := range k.stores {
		k.pubs[i] = feed.New(store, k.space.Tenant, k.space.Environment, k.clock.Now)
	}
	return k
}

func digest(lines ...string) string {
	body := ""
	for _, line := range lines {
		body += line + "\n"
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func (k *kit) put(who int, feedID string, ip netip.Addr, marker string) waf.Feed {
	k.t.Helper()
	out, err := k.pubs[who].Put(context.Background(), feedID, ip, marker)
	if err != nil {
		k.t.Fatalf("address could not be published: %v", err)
	}
	return out
}

func (k *kit) drop(who int, feedID string, ip netip.Addr) waf.Feed {
	k.t.Helper()
	out, err := k.pubs[who].Drop(context.Background(), feedID, ip)
	if err != nil {
		k.t.Fatalf("address could not be removed: %v", err)
	}
	return out
}

func (k *kit) entries(who int, feedID string) (waf.Feed, []waf.FeedEntry) {
	k.t.Helper()
	out, entries, err := k.pubs[who].Entries(context.Background(), feedID)
	if err != nil {
		k.t.Fatalf("list could not be read: %v", err)
	}
	return out, entries
}

func (k *kit) want(got waf.Feed, version int64, published time.Time, lines ...string) {
	k.t.Helper()
	if got.ID != list || got.Version != version || got.Members != len(lines) || got.Digest != digest(lines...) || !got.PublishedAt.Equal(published) {
		k.t.Fatalf("list state %+v, expected version=%d members=%d digest=%s published=%s", got, version, len(lines), digest(lines...), published)
	}
}

func address(i int) netip.Addr {
	if i%2 == 0 {
		return netip.AddrFrom4([4]byte{198, 51, byte(100 + i/256), byte(i)})
	}
	return netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 14: byte(i >> 8), 15: byte(i)})
}

func versionCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	blank, none := k.entries(0, list)
	if blank.ID != list || blank.Version != 0 || blank.Members != 0 || blank.Digest != "" || len(none) != 0 {
		t.Fatalf("a never-published list appeared populated: %+v %v", blank, none)
	}
	k.want(k.put(0, list, first, "wafvox:demo/test act_1"), 1, epoch, "192.0.2.25")
	k.clock.Advance(time.Minute)
	k.want(k.put(1, list, first, "wafvox:demo/test act_2"), 1, epoch, "192.0.2.25")
	k.want(k.put(1, list, sixth, "wafvox:demo/test act_3"), 2, epoch.Add(time.Minute), "192.0.2.25", "2001:db8::1")
	k.want(k.put(0, list, netip.MustParseAddr("::ffff:192.0.2.25"), "wafvox:demo/test act_4"), 2, epoch.Add(time.Minute), "192.0.2.25", "2001:db8::1")
	current, entries := k.entries(1, list)
	k.want(current, 2, epoch.Add(time.Minute), "192.0.2.25", "2001:db8::1")
	wanted := []waf.FeedEntry{{IP: first, Marker: "wafvox:demo/test act_1", Since: 1}, {IP: sixth, Marker: "wafvox:demo/test act_3", Since: 2}}
	if !slices.Equal(entries, wanted) {
		t.Fatalf("list members %+v, expected %+v", entries, wanted)
	}
	k.clock.Advance(time.Minute)
	k.want(k.drop(0, list, first), 3, epoch.Add(2*time.Minute), "2001:db8::1")
	k.clock.Advance(time.Minute)
	k.want(k.drop(1, list, first), 3, epoch.Add(2*time.Minute), "2001:db8::1")
	k.want(k.drop(1, list, sixth), 4, epoch.Add(3*time.Minute))
	k.want(k.put(0, list, first, "wafvox:demo/test act_5"), 5, epoch.Add(3*time.Minute), "192.0.2.25")
	_, entries = k.entries(0, list)
	if len(entries) != 1 || entries[0].Since != 5 || entries[0].Marker != "wafvox:demo/test act_5" {
		t.Fatalf("re-added member carries the old record: %+v", entries)
	}
}

func createCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	if out := k.drop(0, list, first); out.Version != 0 {
		t.Fatalf("removal created a never-published list: %+v", out)
	}
	if out, _ := k.entries(1, list); out.Version != 0 {
		t.Fatalf("list exists after removal: %+v", out)
	}
	made, err := k.pubs[0].Create(ctx, list)
	if err != nil {
		t.Fatalf("list could not be created: %v", err)
	}
	k.want(made, 1, epoch)
	k.clock.Advance(time.Hour)
	again, err := k.pubs[1].Create(ctx, list)
	if err != nil {
		t.Fatalf("list could not be created a second time: %v", err)
	}
	k.want(again, 1, epoch)
	k.want(k.put(1, list, first, "wafvox:demo/test act_1"), 2, epoch.Add(time.Hour), "192.0.2.25")
	kept, err := k.pubs[0].Create(ctx, list)
	if err != nil {
		t.Fatalf("creation returned an error for a full list: %v", err)
	}
	k.want(kept, 2, epoch.Add(time.Hour), "192.0.2.25")
}

func limitCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	for i := range 3 {
		version, err := k.stores[i%2].Put(ctx, k.space, list, address(i), "m", epoch, 3)
		if err != nil || version != int64(i+1) {
			t.Fatalf("member %d could not be added: version=%d error=%v", i+1, version, err)
		}
	}
	if version, err := k.stores[0].Put(ctx, k.space, list, address(3), "m", epoch, 3); !errors.Is(err, feed.ErrFull) {
		t.Fatalf("limit overflow was accepted: version=%d error=%v", version, err)
	}
	if version, err := k.stores[1].Put(ctx, k.space, list, address(1), "m", epoch, 3); err != nil || version != 3 {
		t.Fatalf("existing member was rejected on a full list: version=%d error=%v", version, err)
	}
	snap, err := k.stores[1].Snapshot(ctx, k.space, list)
	if err != nil || snap.Version != 3 || len(snap.Entries) != 3 {
		t.Fatalf("rejected add changed the list: %+v error=%v", snap, err)
	}
	if version, err := k.stores[0].Drop(ctx, k.space, list, address(0), epoch); err != nil || version != 4 {
		t.Fatalf("member could not be removed: version=%d error=%v", version, err)
	}
	if version, err := k.stores[1].Put(ctx, k.space, list, address(3), "m", epoch, 3); err != nil || version != 5 {
		t.Fatalf("member could not be added to the freed slot: version=%d error=%v", version, err)
	}
}

func raceCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	const keep, churn = 100, 50
	for i := range churn {
		k.put(0, list, address(1000+i), "wafvox:demo/test seed")
	}
	var (
		mu    sync.Mutex
		seen  = map[int64]waf.Feed{}
		fails []string
		group sync.WaitGroup
	)
	record := func(out waf.Feed, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			fails = append(fails, err.Error())
			return
		}
		if old, ok := seen[out.Version]; ok && (old.Digest != out.Digest || old.Members != out.Members) {
			fails = append(fails, fmt.Sprintf("version %d returned with two different contents", out.Version))
		}
		seen[out.Version] = out
	}
	ctx := context.Background()
	launch := func(work func() (waf.Feed, error)) {
		group.Add(1)
		go func() {
			defer group.Done()
			record(work())
		}()
	}
	for i := range keep {
		launch(func() (waf.Feed, error) {
			return k.pubs[i%2].Put(ctx, list, address(i), fmt.Sprintf("wafvox:demo/test act_%d", i))
		})
	}
	for i := range churn {
		launch(func() (waf.Feed, error) { return k.pubs[(i+1)%2].Drop(ctx, list, address(1000+i)) })
		launch(func() (waf.Feed, error) {
			return k.pubs[(i+1)%2].Put(ctx, list, address(i), fmt.Sprintf("wafvox:demo/test act_%d", i))
		})
	}
	group.Wait()
	if len(fails) > 0 {
		t.Fatalf("concurrent publish errors: %s", strings.Join(fails, "; "))
	}
	final, entries := k.entries(0, list)
	if final.Version != churn+keep+churn || final.Members != keep || len(entries) != keep {
		t.Fatalf("list after the race version=%d members=%d, expected version=%d members=%d", final.Version, final.Members, churn+keep+churn, keep)
	}
	addrs := make([]netip.Addr, keep)
	for i := range keep {
		addrs[i] = address(i)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	lines := make([]string, keep)
	since := map[int64]bool{}
	for i, entry := range entries {
		lines[i] = addrs[i].String()
		if entry.IP != addrs[i] {
			t.Fatalf("member %d is %s, expected %s", i, entry.IP, addrs[i])
		}
		if entry.Since <= churn || entry.Since > final.Version || since[entry.Since] {
			t.Fatalf("member version is not unique and in range: %+v", entry)
		}
		since[entry.Since] = true
	}
	if final.Digest != digest(lines...) {
		t.Fatalf("digest after the race does not match the published body")
	}
	for version := range seen {
		if version <= churn || version > final.Version {
			t.Fatalf("returned version is out of range: %d", version)
		}
	}
	if last, ok := seen[final.Version]; ok && last.Digest != final.Digest {
		t.Fatalf("latest version appeared with two different digests")
	}
}

func gaplessCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	const total = 200
	ctx := context.Background()
	versions := make([]int64, total)
	errs := make([]error, total)
	var group sync.WaitGroup
	for i := range total {
		group.Add(1)
		go func() {
			defer group.Done()
			versions[i], errs[i] = k.stores[i%2].Put(ctx, k.space, list, address(i), "m", epoch, 1000)
		}()
	}
	group.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("add %d returned an error: %v", i, err)
		}
	}
	slices.Sort(versions)
	for i, version := range versions {
		if version != int64(i+1) {
			t.Fatalf("versions are not gapless and unique: %d at position %d", i+1, version)
		}
	}
	snap, err := k.stores[0].Snapshot(ctx, k.space, list)
	if err != nil || snap.Version != total || len(snap.Entries) != total {
		t.Fatalf("member was lost in a concurrent add: version=%d members=%d error=%v", snap.Version, len(snap.Entries), err)
	}
}

func restartCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	k.put(0, list, first, "wafvox:demo/test act_1")
	k.put(0, list, sixth, "wafvox:demo/test act_2")
	k.drop(0, list, first)
	if err := k.stores[0].Fetched(ctx, k.space, list, waf.FeedFetch{Device: "fw-ist-1", Version: 3, At: epoch}); err != nil {
		t.Fatalf("download could not be recorded: %v", err)
	}
	before, old := k.entries(0, list)
	store := h.Store
	if h.Reopen != nil {
		store = h.Reopen()
	}
	fresh := feed.New(store, k.space.Tenant, k.space.Environment, k.clock.Now)
	after, entries, err := fresh.Entries(ctx, list)
	if err != nil || after != before || !slices.Equal(entries, old) || after.Version != 3 {
		t.Fatalf("restart changed the list: %+v %+v error=%v", after, entries, err)
	}
	next, err := fresh.Put(ctx, list, first, "wafvox:demo/test act_3")
	if err != nil || next.Version != 4 || next.Members != 2 {
		t.Fatalf("version did not continue after restart: %+v error=%v", next, err)
	}
	fetches, err := fresh.Fetches(ctx, list)
	if err != nil || len(fetches) != 1 || fetches[0].Device != "fw-ist-1" || fetches[0].Version != 3 || !fetches[0].At.Equal(epoch) {
		t.Fatalf("restart lost the download record: %+v error=%v", fetches, err)
	}
	if gone, err := fresh.Gone(ctx, list, first); err != nil || gone != 0 {
		t.Fatalf("a removal trace remained for the re-added address: %d error=%v", gone, err)
	}
}

func isolationCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	others := []*feed.Publisher{
		feed.New(h.Store, h.Unique("tenant"), k.space.Environment, k.clock.Now),
		feed.New(h.Store, k.space.Tenant, h.Unique("environment"), k.clock.Now),
	}
	k.put(0, list, first, "wafvox:demo/test act_1")
	k.put(0, list, sixth, "wafvox:demo/test act_2")
	k.drop(0, list, sixth)
	if err := k.stores[0].Fetched(ctx, k.space, list, waf.FeedFetch{Device: "fw-ist-1", Version: 3, At: epoch}); err != nil {
		t.Fatalf("download could not be recorded: %v", err)
	}
	for i, other := range others {
		out, entries, err := other.Entries(ctx, list)
		if err != nil || out.Version != 0 || len(entries) != 0 {
			t.Fatalf("neighbouring namespace %d saw the list: %+v %v error=%v", i, out, entries, err)
		}
		fetches, err := other.Fetches(ctx, list)
		if err != nil || len(fetches) != 0 {
			t.Fatalf("neighbouring namespace %d saw the download record: %v error=%v", i, fetches, err)
		}
		if gone, err := other.Gone(ctx, list, sixth); err != nil || gone != 0 {
			t.Fatalf("neighbouring namespace %d saw the removal trace: %d error=%v", i, gone, err)
		}
		made, err := other.Put(ctx, list, sixth, "neighbour")
		if err != nil || made.Version != 1 || made.Members != 1 || made.Digest != digest("2001:db8::1") {
			t.Fatalf("neighbouring namespace %d could not build its own list: %+v error=%v", i, made, err)
		}
	}
	sibling := k.put(0, "second_list", sixth, "wafvox:demo/test act_9")
	if sibling.Version != 1 || sibling.Members != 1 || sibling.ID != "second_list" {
		t.Fatalf("second list in the same namespace is not independent: %+v", sibling)
	}
	if fetches, err := k.pubs[0].Fetches(ctx, "second_list"); err != nil || len(fetches) != 0 {
		t.Fatalf("second list saw the neighbouring download record: %v error=%v", fetches, err)
	}
	mine, entries := k.entries(1, list)
	if mine.Version != 3 || len(entries) != 1 || entries[0].IP != first || mine.Digest != digest("192.0.2.25") {
		t.Fatalf("neighbouring writes affected the list: %+v %+v", mine, entries)
	}
}

func fetchCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	record := func(who int, device string, version int64, at time.Time) {
		t.Helper()
		if err := k.stores[who].Fetched(ctx, k.space, list, waf.FeedFetch{Device: device, Version: version, At: at}); err != nil {
			t.Fatalf("download could not be recorded: %v", err)
		}
	}
	want := func(expected ...waf.FeedFetch) {
		t.Helper()
		got, err := k.pubs[1].Fetches(ctx, list)
		if err != nil || len(got) != len(expected) {
			t.Fatalf("download record %+v, expected %+v error=%v", got, expected, err)
		}
		for i, item := range expected {
			if got[i].Device != item.Device || got[i].Version != item.Version || !got[i].At.Equal(item.At) {
				t.Fatalf("download record %d is %+v, expected %+v", i, got[i], item)
			}
		}
	}
	record(0, "fw-ist-1", 1, epoch)
	want()
	k.put(0, list, first, "wafvox:demo/test act_1")
	record(0, "fw-ist-1", 1, epoch)
	record(1, "fw-ank-1", 1, epoch.Add(time.Second))
	want(waf.FeedFetch{Device: "fw-ank-1", Version: 1, At: epoch.Add(time.Second)}, waf.FeedFetch{Device: "fw-ist-1", Version: 1, At: epoch})
	record(1, "fw-ank-1", 3, epoch.Add(2*time.Second))
	record(0, "fw-ank-1", 2, epoch.Add(time.Second))
	want(waf.FeedFetch{Device: "fw-ank-1", Version: 3, At: epoch.Add(2 * time.Second)}, waf.FeedFetch{Device: "fw-ist-1", Version: 1, At: epoch})
	record(0, "fw-ank-1", 4, epoch.Add(2*time.Second))
	want(waf.FeedFetch{Device: "fw-ank-1", Version: 4, At: epoch.Add(2 * time.Second)}, waf.FeedFetch{Device: "fw-ist-1", Version: 1, At: epoch})
}

func goneCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	want := func(who int, ip netip.Addr, version int64) {
		t.Helper()
		got, err := k.pubs[who].Gone(ctx, list, ip)
		if err != nil || got != version {
			t.Fatalf("removal trace for %s is %d, expected %d error=%v", ip, got, version, err)
		}
	}
	want(0, first, 0)
	k.put(0, list, first, "wafvox:demo/test act_1")
	k.put(0, list, sixth, "wafvox:demo/test act_2")
	want(1, first, 0)
	k.drop(1, list, first)
	want(0, first, 3)
	want(0, sixth, 0)
	k.put(0, list, first, "wafvox:demo/test act_3")
	want(1, first, 0)
	k.drop(0, list, first)
	k.drop(1, list, sixth)
	want(1, first, 5)
	want(0, sixth, 6)
	want(0, netip.MustParseAddr("::ffff:192.0.2.25"), 5)
}

func shapeCase(t *testing.T, h Harness) {
	ctx := context.Background()
	zone := time.FixedZone("TRT", 3*3600)
	moment := epoch.Add(1234567 * time.Nanosecond).In(zone)
	base := h.Unique("tenant")
	left := feed.New(h.Store, base+"/x", "y}:{z", func() time.Time { return moment })
	right := feed.New(h.Store, base, "x/y}:{z", func() time.Time { return moment })
	made, err := left.Put(ctx, list, first, "wafvox:demo/test act_1")
	if err != nil || made.Version != 1 || !made.PublishedAt.Equal(epoch.Add(time.Millisecond)) || made.PublishedAt.Location() != time.UTC {
		t.Fatalf("publish time was not reduced to milliseconds and UTC: %+v error=%v", made, err)
	}
	if other, entries, err := right.Entries(ctx, list); err != nil || other.Version != 0 || len(entries) != 0 {
		t.Fatalf("names containing a separator fell into the same namespace: %+v %v error=%v", other, entries, err)
	}
	if out, err := right.Put(ctx, list, sixth, "wafvox:demo/test act_2"); err != nil || out.Version != 1 || out.Digest != digest("2001:db8::1") {
		t.Fatalf("second namespace is not independent: %+v error=%v", out, err)
	}
	if out, entries, err := left.Entries(ctx, list); err != nil || out.Version != 1 || len(entries) != 1 || entries[0].IP != first || out.Digest != digest("192.0.2.25") {
		t.Fatalf("first namespace was affected by the second write: %+v %v error=%v", out, entries, err)
	}
}

func graveCase(t *testing.T, h Harness) {
	k := newKit(t, h)
	ctx := context.Background()
	const extra = 8
	total := feed.Tombstones + extra
	errs := make([]error, total)
	var group sync.WaitGroup
	for i := range total {
		group.Add(1)
		go func() {
			defer group.Done()
			_, errs[i] = k.stores[i%2].Put(ctx, k.space, list, address(i), "m", epoch, feed.MaxEntries)
		}()
	}
	group.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("member %d could not be added: %v", i, err)
		}
	}
	for i := range total {
		if version, err := k.stores[i%2].Drop(ctx, k.space, list, address(i), epoch); err != nil || version != int64(total+i+1) {
			t.Fatalf("member %d could not be removed: version=%d error=%v", i, version, err)
		}
	}
	for i := range total {
		wanted := int64(total + i + 1)
		if i < extra {
			wanted = 0
		}
		if got, err := k.stores[0].Gone(ctx, k.space, list, address(i)); err != nil || got != wanted {
			t.Fatalf("removal trace of address %d is %d, expected %d error=%v", i, got, wanted, err)
		}
	}
}
