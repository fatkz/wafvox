package olap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wafcore/internal/usagewire"
)

func noSync(f *os.File) error { return nil }

func testEvent(org, agent, request, addr string) Event {
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	return Event{OrgID: org, EnvironmentID: "00000000-0000-0000-0000-000000000002", SiteID: "00000000-0000-0000-0000-000000000003", AgentID: agent, RequestID: request, DecisionID: "dec-" + request, RouteID: "route1", PolicyVersion: "v1", Mode: "enforce", Action: "block", WouldAction: "block", Origin: "coraza", Severity: "HIGH", ReasonCode: "SQL_INJECTION", RuleID: "942100", Field: "ARGS:q", HTTPStatus: 403, ClientAddress: addr, At: now, ReceivedAt: now.Add(time.Second)}
}

func testMinute(org, agent, epoch string, seq uint64) Minute {
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	return Minute{OrgID: org, EnvironmentID: "00000000-0000-0000-0000-000000000002", SiteID: "00000000-0000-0000-0000-000000000003", AgentID: agent, ReceivedAt: now.Add(time.Second), Record: usagewire.Minute{
		Epoch: epoch, Seq: seq, Minute: now.Truncate(time.Minute), PolicyVersion: "v1", Totals: usagewire.Counts{Allowed: 100, Observed: 5, BlockedSecurity: 2}, Decisions: 107, Routes: []usagewire.Route{{RouteID: "default", Counts: usagewire.Counts{Allowed: 100, Observed: 5, BlockedSecurity: 2}}},
	}}
}

const org1 = "11111111-1111-1111-1111-111111111111"
const org2 = "22222222-2222-2222-2222-222222222222"
const agent1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
const epoch1 = "ep_01JBAAAAABBBBCCCDDDDEEEEEE"

func TestMaskAddress(t *testing.T) {
	cases := map[string]string{
		"192.168.1.42": "192.168.1.0/24",
		"10.0.0.1":     "10.0.0.0/24",
		"2001:db8::1":  "2001:db8::/48",
		"2001:0db8:1234:5678:9abc:def0:1234:5678": "2001:db8:1234::/48",
		"":        "",
		"garbage": "",
	}
	for input, want := range cases {
		got := MaskAddress(input)
		if got != want {
			t.Errorf("MaskAddress(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestEventRowHasOrgAndMaskedAddress(t *testing.T) {
	event := testEvent(org1, agent1, "req-001", "192.168.1.42")
	buf, ok := event.prepare(10 * time.Minute)
	if !ok {
		t.Fatal("prepare returned false")
	}
	payload, ok := unframe(buf.frame)
	if !ok {
		t.Fatal("unframe failed")
	}
	var env envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		t.Fatal(err)
	}
	if env.Table != TableEvents {
		t.Errorf("table = %q", env.Table)
	}
	var row eventRow
	if err := json.Unmarshal(env.Row, &row); err != nil {
		t.Fatal(err)
	}
	if row.OrgID != org1 {
		t.Errorf("org_id = %q", row.OrgID)
	}
	if row.ClientNetwork != "192.168.1.0/24" {
		t.Errorf("client_network = %q, want masked", row.ClientNetwork)
	}
	if row.EventID == "" {
		t.Error("event_id empty")
	}
}

func TestMinuteRowHasOrg(t *testing.T) {
	minute := testMinute(org1, agent1, epoch1, 1)
	buf, ok := minute.prepare(10 * time.Minute)
	if !ok {
		t.Fatal("prepare returned false")
	}
	payload, ok := unframe(buf.frame)
	if !ok {
		t.Fatal("unframe failed")
	}
	var env envelope
	json.Unmarshal(payload, &env)
	var row minuteRow
	json.Unmarshal(env.Row, &row)
	if row.OrgID != org1 {
		t.Errorf("org_id = %q", row.OrgID)
	}
	if row.RecordID == "" {
		t.Error("record_id empty")
	}
	if len(row.RouteIDs) != 1 || row.RouteIDs[0] != "default" {
		t.Errorf("routes = %v", row.RouteIDs)
	}
}

func TestDiskRoundTrip(t *testing.T) {
	dir := t.TempDir()
	d, err := openDisk(dir, 4096, 1<<20, noSync)
	if err != nil {
		t.Fatal(err)
	}
	payload := frame([]byte(`{"t":"events","i":"id1","r":{}}`))
	written, err := d.append([][]byte{payload, payload})
	if err != nil || written != 2 {
		t.Fatalf("append = %d, %v", written, err)
	}
	records, next, err := d.read(100, 1<<20)
	if err != nil || len(records) != 2 {
		t.Fatalf("read = %d, %v", len(records), err)
	}
	if err := d.ack(next); err != nil {
		t.Fatal(err)
	}
	records, _, _ = d.read(100, 1<<20)
	if len(records) != 0 {
		t.Fatalf("after ack still %d records", len(records))
	}
	d.close()
}

func TestDiskBoundedSize(t *testing.T) {
	dir := t.TempDir()
	d, err := openDisk(dir, 128, 512, noSync)
	if err != nil {
		t.Fatal(err)
	}
	payload := frame([]byte(`{"t":"events","i":"id1","r":{"org_id":"x"}}`))
	total := 0
	for i := 0; i < 100; i++ {
		n, _ := d.append([][]byte{payload})
		total += n
	}
	if total >= 100 {
		t.Fatalf("disk should have rejected some; total = %d", total)
	}
	if d.used() > 512 {
		t.Fatalf("used = %d, exceeds max 512", d.used())
	}
	d.close()
}

type fakeInserter struct {
	mu       sync.Mutex
	calls    int
	rows     map[string][][]byte
	failNext int
	failErr  error
}

func (f *fakeInserter) Insert(_ context.Context, table string, rows [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failNext > 0 {
		f.failNext--
		return f.failErr
	}
	if f.rows == nil {
		f.rows = map[string][][]byte{}
	}
	for _, row := range rows {
		cp := make([]byte, len(row))
		copy(cp, row)
		f.rows[table] = append(f.rows[table], cp)
	}
	return nil
}

func (f *fakeInserter) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeInserter) RowCount(table string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rows[table])
}

func sinkConfig(dir string, client Inserter) Config {
	return Config{Dir: dir, Client: client, MaxDiskBytes: 1 << 20, SegmentBytes: 4096, MemoryBytes: 1 << 20, BatchRows: 100, BatchBytes: 1 << 20, Linger: 10 * time.Millisecond, Idle: 10 * time.Millisecond, RetryMin: 10 * time.Millisecond, RetryMax: 50 * time.Millisecond, LateAfter: 10 * time.Minute, StallAfter: 200 * time.Millisecond, AlertEvery: 50 * time.Millisecond, StatusEvery: 50 * time.Millisecond, DeadMaxBytes: 1 << 20, RecentIDs: 256, Logger: discardLogger()}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func waitRows(t *testing.T, inserter *fakeInserter, table string, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case <-deadline:
			t.Fatalf("expected %d rows in %s within %v, got %d", want, table, timeout, inserter.RowCount(table))
		default:
		}
		if inserter.RowCount(table) >= want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func TestSinkBatchDelivery(t *testing.T) {
	dir := t.TempDir()
	inserter := &fakeInserter{}
	cfg := sinkConfig(dir, inserter)
	sink, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go sink.Run(ctx)
	time.Sleep(50 * time.Millisecond)
	events := make([]Event, 5)
	for i := range events {
		events[i] = testEvent(org1, agent1, fmt.Sprintf("req-%03d", i), "10.0.0.1")
	}
	sink.Events(events)
	waitRows(t, inserter, TableEvents, 5, 5*time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for sink.Stats().Delivered < 5 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	time.Sleep(50 * time.Millisecond)
	stats := sink.Stats()
	if stats.Delivered < 5 {
		t.Errorf("delivered = %d", stats.Delivered)
	}
}

func TestSinkRetryOnFailure(t *testing.T) {
	dir := t.TempDir()
	inserter := &fakeInserter{failNext: 2, failErr: errors.New("transient")}
	cfg := sinkConfig(dir, inserter)
	sink, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go sink.Run(ctx)
	time.Sleep(50 * time.Millisecond)
	sink.Events([]Event{testEvent(org1, agent1, "retry-1", "10.0.0.1")})
	waitRows(t, inserter, TableEvents, 1, 5*time.Second)
	cancel()
	time.Sleep(50 * time.Millisecond)
	stats := sink.Stats()
	if stats.Retries < 1 {
		t.Errorf("retries = %d", stats.Retries)
	}
}

func TestSinkDuplicateDelivery(t *testing.T) {
	dir := t.TempDir()
	inserter := &fakeInserter{}
	cfg := sinkConfig(dir, inserter)
	sink, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	event := testEvent(org1, agent1, "dup-1", "10.0.0.1")
	sink.Events([]Event{event})
	sink.Events([]Event{event})
	stats := sink.Stats()
	if stats.Duplicates < 1 {
		t.Errorf("duplicates = %d, want >= 1", stats.Duplicates)
	}
}

func TestSinkDeadLetter(t *testing.T) {
	dir := t.TempDir()
	inserter := &fakeInserter{failNext: 100, failErr: &Refusal{Status: 400, Code: 27, Permanent: true}}
	cfg := sinkConfig(dir, inserter)
	cfg.BatchRows = 1
	var alertKinds []string
	var alertMu sync.Mutex
	cfg.Alert = func(a Alert) {
		alertMu.Lock()
		alertKinds = append(alertKinds, a.Kind)
		alertMu.Unlock()
	}
	sink, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go sink.Run(ctx)
	time.Sleep(50 * time.Millisecond)
	sink.Events([]Event{testEvent(org1, agent1, "dead-1", "10.0.0.1")})
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("dead letter not recorded")
		default:
		}
		if sink.Stats().DeadLettered >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	time.Sleep(50 * time.Millisecond)
	dead, _ := os.ReadFile(filepath.Join(dir, deadDir, deadName))
	if !bytes.Contains(dead, []byte("dead-1")) {
		t.Error("dead letter file missing the record id")
	}
	alertMu.Lock()
	found := false
	for _, kind := range alertKinds {
		if kind == AlertDeadLetter {
			found = true
		}
	}
	alertMu.Unlock()
	if !found {
		t.Error("dead_letter alert not raised")
	}
}

func TestSinkLateCorrection(t *testing.T) {
	dir := t.TempDir()
	inserter := &fakeInserter{}
	cfg := sinkConfig(dir, inserter)
	cfg.LateAfter = time.Millisecond
	sink, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)
	event := Event{OrgID: org1, EnvironmentID: "00000000-0000-0000-0000-000000000002", SiteID: "00000000-0000-0000-0000-000000000003", AgentID: agent1, RequestID: "late-1", DecisionID: "dec-late-1", RouteID: "route1", Mode: "enforce", Action: "allow", WouldAction: "allow", Origin: "coraza", Severity: "NONE", ReasonCode: "PASSED", HTTPStatus: 200, At: now.Add(-time.Hour), ReceivedAt: now}
	sink.Events([]Event{event})
	stats := sink.Stats()
	if stats.Late < 1 {
		t.Errorf("late = %d, want >= 1", stats.Late)
	}
}

func TestSinkTenantKeyOnEveryRow(t *testing.T) {
	inserter := &fakeInserter{}
	dir := t.TempDir()
	cfg := sinkConfig(dir, inserter)
	sink, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go sink.Run(ctx)
	time.Sleep(50 * time.Millisecond)
	sink.Events([]Event{testEvent(org1, agent1, "t1", "10.0.0.1"), testEvent(org2, agent1, "t2", "10.0.0.2")})
	sink.Minutes([]Minute{testMinute(org1, agent1, epoch1, 1), testMinute(org2, agent1, epoch1, 2)})
	waitRows(t, inserter, TableEvents, 2, 5*time.Second)
	waitRows(t, inserter, TableMinutes, 2, 5*time.Second)
	cancel()
	time.Sleep(50 * time.Millisecond)
	for table, rows := range inserter.rows {
		for index, row := range rows {
			if !bytes.Contains(row, []byte(`"org_id"`)) {
				t.Errorf("%s row %d missing org_id", table, index)
			}
		}
	}
}

func TestClickHouseClient(t *testing.T) {
	var received atomic.Int64
	var bodies [][]byte
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, data)
		mu.Unlock()
		received.Add(1)
		user := r.Header.Get("X-ClickHouse-User")
		key := r.Header.Get("X-ClickHouse-Key")
		if user != "writer" || key != "secretpassword1234" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	client, err := NewClient(Endpoint{URL: server.URL, Database: "waf_analytics", User: "writer", Password: "secretpassword1234"})
	if err != nil {
		t.Fatal(err)
	}
	rows := [][]byte{[]byte(`{"event_id":"e1","org_id":"o1"}`), []byte(`{"event_id":"e2","org_id":"o2"}`)}
	if err := client.Insert(context.Background(), TableEvents, rows); err != nil {
		t.Fatal(err)
	}
	if received.Load() != 1 {
		t.Errorf("requests = %d", received.Load())
	}
	mu.Lock()
	body := bodies[0]
	mu.Unlock()
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 2 {
		t.Errorf("lines = %d", len(lines))
	}
}

func TestClickHouseRefusal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-ClickHouse-Exception-Code", "27")
		w.WriteHeader(400)
		w.Write([]byte("Code: 27. Cannot parse something"))
	}))
	defer server.Close()
	client, err := NewClient(Endpoint{URL: server.URL, Database: "waf_analytics", User: "writer", Password: "secretpassword1234"})
	if err != nil {
		t.Fatal(err)
	}
	err = client.Insert(context.Background(), TableEvents, [][]byte{[]byte(`{"bad":true}`)})
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("expected Refusal, got %T: %v", err, err)
	}
	if !refusal.Permanent {
		t.Error("code 27 should be permanent")
	}
}

func TestSchemaStatements(t *testing.T) {
	plan := SchemaPlan{Database: "waf_analytics", Writer: "waf_writer", Reader: "waf_reader", WriterPassword: "writersecretpassword", ReaderPassword: "readersecretpassword", RetentionDays: 90}
	statements, err := plan.Statements()
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) < 10 {
		t.Fatalf("got %d statements", len(statements))
	}
	for _, stmt := range statements {
		if strings.Contains(stmt, "writersecretpassword") || strings.Contains(stmt, "readersecretpassword") {
			t.Error("plaintext password in statement")
		}
	}
	tables := 0
	for _, stmt := range statements {
		if strings.Contains(stmt, "ReplacingMergeTree") {
			tables++
			if !strings.Contains(stmt, "org_id UUID") {
				t.Error("table missing org_id column")
			}
		}
	}
	if tables != 2 {
		t.Errorf("expected 2 ReplacingMergeTree tables, got %d", tables)
	}
}

func TestReconcile(t *testing.T) {
	from := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	ledger := &fakeLedger{events: map[DayKey]int64{{org1, "2026-06-01"}: 100}, minutes: map[DayKey]int64{{org1, "2026-06-01"}: 50}}
	reader := &fakeReader{counts: map[string]map[DayKey]int64{TableEvents: {{org1, "2026-06-01"}: 95}, TableMinutes: {{org1, "2026-06-01"}: 50}}}
	report, err := Reconcile(context.Background(), ledger, reader, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if report.Missing != 5 {
		t.Errorf("missing = %d, want 5", report.Missing)
	}
	if report.Extra != 0 {
		t.Errorf("extra = %d, want 0", report.Extra)
	}
	if len(report.Differences) != 1 {
		t.Fatalf("differences = %d", len(report.Differences))
	}
	if report.Differences[0].Stream != StreamEvents {
		t.Errorf("stream = %q", report.Differences[0].Stream)
	}
}

func TestSinkMinuteDeliveryAndDedup(t *testing.T) {
	dir := t.TempDir()
	inserter := &fakeInserter{}
	cfg := sinkConfig(dir, inserter)
	sink, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go sink.Run(ctx)
	time.Sleep(50 * time.Millisecond)
	m := testMinute(org1, agent1, epoch1, 42)
	sink.Minutes([]Minute{m})
	waitRows(t, inserter, TableMinutes, 1, 5*time.Second)
	sink.Minutes([]Minute{m})
	time.Sleep(100 * time.Millisecond)
	cancel()
	time.Sleep(50 * time.Millisecond)
	stats := sink.Stats()
	if stats.Duplicates < 1 {
		t.Errorf("minute duplicate not detected: duplicates=%d", stats.Duplicates)
	}
	if inserter.RowCount(TableMinutes) != 1 {
		t.Errorf("expected 1 minute row, got %d", inserter.RowCount(TableMinutes))
	}
}

type fakeLedger struct {
	events, minutes map[DayKey]int64
}

func (f *fakeLedger) Counts(_ context.Context, _, _ time.Time) (map[DayKey]int64, map[DayKey]int64, error) {
	return f.events, f.minutes, nil
}

type fakeReader struct {
	counts map[string]map[DayKey]int64
}

func (f *fakeReader) Database() string { return "waf_analytics" }

func (f *fakeReader) Query(_ context.Context, stmt string) ([]byte, error) {
	table := ""
	if strings.Contains(stmt, TableEvents) {
		table = TableEvents
	} else if strings.Contains(stmt, TableMinutes) {
		table = TableMinutes
	}
	var buf bytes.Buffer
	for key, count := range f.counts[table] {
		row, _ := json.Marshal(countRow{Org: key.Org, Day: key.Day, Count: looseCount(count)})
		buf.Write(row)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}
