package panosfake

import (
	"strings"
	"time"

	"wafcore/internal/waf/feed/feedfake"
)

const Capacity = 50000

type Device = feedfake.Device

func Parse(line string) (feedfake.Entry, feedfake.Kind) {
	text := strings.TrimSpace(line)
	if text == "" {
		return feedfake.Entry{}, feedfake.Skip
	}
	token, _, _ := strings.Cut(text, " ")
	entry, ok := feedfake.Span(token)
	if !ok {
		return feedfake.Entry{}, feedfake.Invalid
	}
	return entry, feedfake.Load
}

func New(now func() time.Time, options ...feedfake.Option) *Device {
	return feedfake.New(now, feedfake.Rules{Product: "panos", Scheme: feedfake.Basic, Parse: Parse, Capacity: Capacity, SecureOnly: true, AuthClears: true}, options...)
}
