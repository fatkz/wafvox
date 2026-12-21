package olap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"time"
)

const (
	StreamEvents  = "events"
	StreamMinutes = "minutes"
)

type DayKey struct {
	Org string
	Day string
}

type Ledger interface {
	Counts(ctx context.Context, from, to time.Time) (events, minutes map[DayKey]int64, err error)
}

type Querier interface {
	Query(ctx context.Context, statement string) ([]byte, error)
	Database() string
}

type Difference struct {
	Stream string `json:"stream"`
	Org    string `json:"org"`
	Day    string `json:"day"`
	Ledger int64  `json:"ledger"`
	Sink   int64  `json:"sink"`
}

type Report struct {
	From        time.Time    `json:"from"`
	To          time.Time    `json:"to"`
	Compared    int          `json:"compared"`
	Missing     int64        `json:"missing"`
	Extra       int64        `json:"extra"`
	Differences []Difference `json:"differences"`
}

type looseCount int64

func (c *looseCount) UnmarshalJSON(data []byte) error {
	text := string(bytes.Trim(data, `"`))
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return err
	}
	*c = looseCount(value)
	return nil
}

type countRow struct {
	Org   string     `json:"org"`
	Day   string     `json:"day"`
	Count looseCount `json:"n"`
}

func sinkCounts(ctx context.Context, reader Querier, table, id, column string, from, to time.Time) (map[DayKey]int64, error) {
	statement := "SELECT toString(org_id) AS org, toString(toDate(" + column + ", 'UTC')) AS day, uniqExact(" + id + ") AS n FROM " + reader.Database() + "." + table +
		" WHERE " + column + " >= toDateTime('" + from.UTC().Format(minuteLayout) + "', 'UTC') AND " + column + " < toDateTime('" + to.UTC().Format(minuteLayout) + "', 'UTC') GROUP BY org, day FORMAT JSONEachRow"
	data, err := reader.Query(ctx, statement)
	if err != nil {
		return nil, err
	}
	out := map[DayKey]int64{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 1<<16), 1<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var row countRow
		if err := json.Unmarshal(line, &row); err != nil || !tenantPattern.MatchString(row.Org) {
			return nil, errors.New("clickhouse returned an unreadable count row")
		}
		out[DayKey{Org: row.Org, Day: row.Day}] = int64(row.Count)
	}
	return out, scanner.Err()
}

func compare(stream string, ledger, sink map[DayKey]int64, report *Report) {
	keys := map[DayKey]struct{}{}
	for key := range ledger {
		keys[key] = struct{}{}
	}
	for key := range sink {
		keys[key] = struct{}{}
	}
	for key := range keys {
		report.Compared++
		have, want := sink[key], ledger[key]
		if have == want {
			continue
		}
		if want > have {
			report.Missing += want - have
		} else {
			report.Extra += have - want
		}
		report.Differences = append(report.Differences, Difference{Stream: stream, Org: key.Org, Day: key.Day, Ledger: want, Sink: have})
	}
}

func Reconcile(ctx context.Context, ledger Ledger, reader Querier, from, to time.Time) (Report, error) {
	report := Report{From: from.UTC(), To: to.UTC(), Differences: []Difference{}}
	if !to.After(from) {
		return report, errors.New("reconciliation window is empty")
	}
	events, minutes, err := ledger.Counts(ctx, from, to)
	if err != nil {
		return report, err
	}
	sinkEvents, err := sinkCounts(ctx, reader, TableEvents, "event_id", "at", from, to)
	if err != nil {
		return report, err
	}
	sinkMinutes, err := sinkCounts(ctx, reader, TableMinutes, "record_id", "minute", from, to)
	if err != nil {
		return report, err
	}
	compare(StreamEvents, events, sinkEvents, &report)
	compare(StreamMinutes, minutes, sinkMinutes, &report)
	sort.Slice(report.Differences, func(i, j int) bool {
		a, b := report.Differences[i], report.Differences[j]
		if a.Stream != b.Stream {
			return a.Stream < b.Stream
		}
		if a.Org != b.Org {
			return a.Org < b.Org
		}
		return a.Day < b.Day
	})
	return report, nil
}
