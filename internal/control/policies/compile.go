package policies

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"wafcore/internal/engine"
	"wafcore/internal/policy"
)

const cacheSize = 8

type fingerprint [sha256.Size]byte

type snapshots struct {
	mu    sync.Mutex
	items map[fingerprint]*engine.Snapshot
	order []fingerprint
}

func newSnapshots() *snapshots {
	return &snapshots{items: map[fingerprint]*engine.Snapshot{}}
}

func (c *snapshots) touch(key fingerprint) {
	for index, item := range c.order {
		if item == key {
			copy(c.order[index:], c.order[index+1:])
			c.order[len(c.order)-1] = key
			return
		}
	}
	c.order = append(c.order, key)
}

func (c *snapshots) get(key fingerprint) *engine.Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	found := c.items[key]
	if found != nil {
		c.touch(key)
	}
	return found
}

func (c *snapshots) put(key fingerprint, fresh *engine.Snapshot) *engine.Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	if kept := c.items[key]; kept != nil {
		fresh.Close()
		c.touch(key)
		return kept
	}
	c.items[key] = fresh
	c.touch(key)
	if len(c.order) > cacheSize {
		oldest := c.order[0]
		copy(c.order, c.order[1:])
		c.order = c.order[:len(c.order)-1]
		c.items[oldest].Close()
		delete(c.items, oldest)
	}
	return fresh
}

func identify(bundle *policy.Bundle, now time.Time) (fingerprint, error) {
	var key fingerprint
	hash := sha256.New()
	hash.Write([]byte(bundle.Tenant))
	hash.Write([]byte{0, byte(bundle.Security.Paranoia), byte(bundle.Security.AnomalyThreshold)})
	if err := json.NewEncoder(hash).Encode(bundle.Routes); err != nil {
		return key, err
	}
	for _, route := range bundle.Routes {
		for _, exclusion := range route.Exclusions {
			expired := byte(0)
			if exclusion.ExpiresAt != nil && !now.Before(*exclusion.ExpiresAt) {
				expired = 1
			}
			hash.Write([]byte{expired})
		}
	}
	hash.Sum(key[:0])
	return key, nil
}

func (s *service) compile(bundle *policy.Bundle) (*engine.Snapshot, error) {
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	key, err := identify(bundle, s.app.Now())
	if err != nil {
		return nil, err
	}
	if found := s.cache.get(key); found != nil {
		return found, nil
	}
	fresh, err := engine.Compile(bundle)
	if err != nil {
		return nil, err
	}
	return s.cache.put(key, fresh), nil
}

const (
	scannerMarker = "rule set could not be loaded"
	exprFailed    = "expression could not be compiled"
)

var (
	ruleMarker   = regexp.MustCompile(`(?: [a-z_-]+ rule|(?:^|: )rule [^ :]+): `)
	quotedValue  = regexp.MustCompile(`:? ?"(?:[^"\\]|\\.)*"`)
	exprPosition = regexp.MustCompile(`<input>:([0-9]{1,6}):([0-9]{1,6})`)
	exprCost     = regexp.MustCompile(`^expression cost exceeds the limit: [0-9]{1,20}$`)
	exprCauses   = []string{"expression does not produce a boolean", "expression cost could not be estimated"}
)

func cause(text string) string {
	if exprCost.MatchString(text) {
		return text
	}
	for _, known := range exprCauses {
		if text == known {
			return known
		}
	}
	if at := exprPosition.FindStringSubmatch(text); at != nil && strings.HasPrefix(text, exprFailed) {
		return exprFailed + " (line " + at[1] + ", column " + at[2] + ")"
	}
	return exprFailed
}

func detail(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	if at := ruleMarker.FindStringIndex(line); at != nil {
		line = line[:at[1]] + cause(line[at[1]:])
	}
	if cut := strings.Index(line, scannerMarker); cut >= 0 {
		line = line[:cut+len(scannerMarker)]
	}
	line = strings.TrimSpace(quotedValue.ReplaceAllString(line, ""))
	if utf8.RuneCountInString(line) > maxDetailLength {
		line = string([]rune(line)[:maxDetailLength])
	}
	return line
}

func uncompilable(status int, code string, err error) error {
	return rejectWith(status, code, map[string]any{"detail": detail(err)})
}
