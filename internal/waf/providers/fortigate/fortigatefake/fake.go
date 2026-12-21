package fortigatefake

import (
	"strings"
	"time"

	"wafcore/internal/waf/feed/feedfake"
)

const EntryLimit = 300000

type Device = feedfake.Device

func Parse(line string) (feedfake.Entry, feedfake.Kind) {
	text := strings.TrimSpace(line)
	if text == "" || strings.HasPrefix(text, "#") {
		return feedfake.Entry{}, feedfake.Skip
	}
	entry, ok := feedfake.Span(text)
	if !ok {
		return feedfake.Entry{}, feedfake.Invalid
	}
	return entry, feedfake.Load
}

func New(now func() time.Time, options ...feedfake.Option) *Device {
	return feedfake.New(now, feedfake.Rules{Product: "fortigate", Scheme: feedfake.Basic, Agent: "curl/7.58.0", Parse: Parse, Capacity: EntryLimit}, options...)
}
