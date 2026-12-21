package probe

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/httpx"
	"wafcore/internal/ids"
)

const maxRemembered = 1024

type Traffic struct {
	counts [5]atomic.Uint64
}

func entryIndex(entry string) int {
	for index, name := range Entries {
		if name == entry {
			return index
		}
	}
	return -1
}

func (t *Traffic) Count(entry string) {
	if index := entryIndex(entry); index >= 0 {
		t.counts[index].Add(1)
	}
}

func (t *Traffic) Snapshot() map[string]uint64 {
	out := make(map[string]uint64, len(Entries))
	for index, name := range Entries {
		if value := t.counts[index].Load(); value > 0 {
			out[name] = value
		}
	}
	return out
}

func ProxyEntry(peer string) string {
	name := strings.ToLower(peer)
	switch {
	case strings.HasPrefix(name, EntryApache), strings.HasPrefix(name, "httpd"):
		return EntryApache
	case strings.HasPrefix(name, EntryNginx):
		return EntryNginx
	}
	return EntryProxy
}

type Receiver struct {
	Key     ed25519.PublicKey
	Site    func() string
	Now     func() time.Time
	Lookup  func(requestID string) (Decision, bool)
	Report  func(Arrival)
	Traffic *Traffic

	mu   sync.Mutex
	used map[string]int64
}

type capture struct {
	http.ResponseWriter
	status int
}

func (c *capture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *capture) Write(data []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.ResponseWriter.Write(data)
}

func (c *capture) Unwrap() http.ResponseWriter {
	return c.ResponseWriter
}

func (c *capture) Flush() {
	if flusher, ok := c.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (rc *Receiver) once(claims Claims, now time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.used == nil {
		rc.used = map[string]int64{}
	}
	if _, seen := rc.used[claims.Nonce]; seen {
		return false
	}
	if len(rc.used) >= maxRemembered {
		for nonce, expires := range rc.used {
			if expires <= now.Unix() {
				delete(rc.used, nonce)
			}
		}
		if len(rc.used) >= maxRemembered {
			return false
		}
	}
	rc.used[claims.Nonce] = claims.Expires
	return true
}

func (rc *Receiver) admit(r *http.Request, token string, now time.Time) (Claims, bool) {
	if r.Method != http.MethodPost || rc.Site == nil {
		return Claims{}, false
	}
	claims, err := Verify(rc.Key, token, rc.Site(), now)
	if err != nil || !rc.once(claims, now) {
		return Claims{}, false
	}
	return claims, true
}

func (rc *Receiver) Wrap(entry func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := entry(r)
		if rc.Traffic != nil {
			rc.Traffic.Count(kind)
		}
		token := r.Header.Get(Header)
		if token == "" {
			next.ServeHTTP(w, r)
			return
		}
		r.Header.Del(Header)
		now := time.Now()
		if rc.Now != nil {
			now = rc.Now()
		}
		claims, admitted := rc.admit(r, token, now)
		if !admitted {
			next.ServeHTTP(w, r)
			return
		}
		original := r.Body
		data, err := io.ReadAll(io.LimitReader(original, MaxBody+1))
		arrival := Arrival{Token: token, Entry: kind, Markers: markers(r.Header, requestMarkers)}
		arrival.BodyIntact = err == nil && len(data) <= MaxBody && Digest(data) == claims.Digest
		if claims.Kind == KindRefuse {
			id := ids.NewAt("req_", now)
			w.Header().Set("X-Request-Id", id)
			httpx.ClientProblem(w, http.StatusForbidden, "forbidden", ReasonRefused, "", id)
			arrival.Applied, arrival.Action, arrival.WouldAction = "block", "block", "block"
			arrival.ReasonCode, arrival.RuleID, arrival.Status, arrival.RequestID = ReasonRefused, RuleRefused, http.StatusForbidden, id
			rc.deliver(arrival)
			return
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(data), original), original}
		writer := &capture{ResponseWriter: w}
		next.ServeHTTP(writer, r)
		arrival.Status, arrival.RequestID = writer.status, w.Header().Get("X-Request-Id")
		if rc.Lookup != nil {
			if decision, found := rc.Lookup(arrival.RequestID); found {
				arrival.Applied, arrival.Action, arrival.WouldAction = decision.Applied, decision.Action, decision.WouldAction
				arrival.ReasonCode, arrival.RuleID, arrival.RouteID = decision.ReasonCode, decision.RuleID, decision.RouteID
				arrival.Mode, arrival.PolicyVersion, arrival.Forwarded = decision.Mode, decision.PolicyVersion, decision.Forwarded
			}
		}
		rc.deliver(arrival)
	})
}

func (rc *Receiver) deliver(arrival Arrival) {
	if rc.Report != nil {
		rc.Report(arrival)
	}
}
