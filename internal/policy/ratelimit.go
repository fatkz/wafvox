package policy

import "fmt"

const (
	RateKeyAddress  = "address"
	RateKeySession  = "session"
	MaxRateRequests = 100000
	MaxRateWindow   = 86400
)

var RateKeys = []string{RateKeyAddress, RateKeySession}

type RateLimit struct {
	Requests      int    `json:"requests"`
	WindowSeconds int    `json:"window_seconds"`
	Key           string `json:"key"`
}

func (l *RateLimit) validate() error {
	if l == nil {
		return nil
	}
	if l.Requests < 1 || l.Requests > MaxRateRequests {
		return fmt.Errorf("rate limit must allow between 1 and %d requests", MaxRateRequests)
	}
	if l.WindowSeconds < 1 || l.WindowSeconds > MaxRateWindow {
		return fmt.Errorf("rate limit window must be between 1 and %d seconds", MaxRateWindow)
	}
	if !contains(RateKeys, l.Key) {
		return fmt.Errorf("unknown rate limit key: %q", l.Key)
	}
	return nil
}
