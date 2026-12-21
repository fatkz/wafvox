package customfeedfake

import (
	"net/netip"
	"time"

	"wafcore/internal/waf/feed/feedfake"
)

const Capacity = 50000

type Device = feedfake.Device

func Parse(line string) (feedfake.Entry, feedfake.Kind) {
	addr, err := netip.ParseAddr(line)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != line {
		return feedfake.Entry{}, feedfake.Invalid
	}
	return feedfake.Entry{From: addr, To: addr}, feedfake.Load
}

func New(now func() time.Time, options ...feedfake.Option) *Device {
	return feedfake.New(now, feedfake.Rules{Product: "custom_feed", Scheme: feedfake.Bearer, Parse: Parse, Capacity: Capacity}, options...)
}
