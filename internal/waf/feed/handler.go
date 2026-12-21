package feed

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"wafcore/internal/waf"
)

const contentType = "text/plain; charset=utf-8"

type Authorizer func(r *http.Request, feedID string) (device string, ok bool)

type verdict struct {
	unavailable bool
	challenges  []string
}

type verdictKey struct{}

func pending(r *http.Request) *verdict {
	state, _ := r.Context().Value(verdictKey{}).(*verdict)
	return state
}

func Unavailable(r *http.Request) {
	if state := pending(r); state != nil {
		state.unavailable = true
	}
}

func Challenge(r *http.Request, challenge string) {
	if state := pending(r); state != nil && !slices.Contains(state.challenges, challenge) {
		state.challenges = append(state.challenges, challenge)
	}
}

func feedOf(path string) (string, bool) {
	name, ok := strings.CutPrefix(path, "/feeds/")
	if !ok {
		return "", false
	}
	feedID, ok := strings.CutSuffix(name, ".txt")
	return feedID, ok && feedShape.MatchString(feedID)
}

func confirms(values []string, etag string) bool {
	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
			if strings.TrimPrefix(strings.TrimSpace(part), "W/") == etag {
				return true
			}
		}
	}
	return false
}

func refuse(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

func (p *Publisher) Handler(auth Authorizer) http.Handler {
	if auth == nil {
		panic("list publishing cannot be opened without credential checks")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.serve(w, r, auth)
	})
}

func (p *Publisher) serve(w http.ResponseWriter, r *http.Request, auth Authorizer) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	feedID, ok := feedOf(r.URL.Path)
	if !ok {
		refuse(w, http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		header.Set("Allow", http.MethodGet)
		refuse(w, http.StatusMethodNotAllowed)
		return
	}
	state := &verdict{}
	device, ok := auth(r.WithContext(context.WithValue(r.Context(), verdictKey{}, state)), feedID)
	if !ok || !deviceShape.MatchString(device) {
		if !ok && state.unavailable {
			refuse(w, http.StatusServiceUnavailable)
			return
		}
		for _, challenge := range state.challenges {
			header.Add("WWW-Authenticate", challenge)
		}
		refuse(w, http.StatusUnauthorized)
		return
	}
	current, err := p.view(r.Context(), feedID, 0)
	if err != nil {
		refuse(w, http.StatusServiceUnavailable)
		return
	}
	if current.feed.Version == 0 {
		refuse(w, http.StatusNotFound)
		return
	}
	etag := `"` + current.feed.Digest + `"`
	fetch := waf.FeedFetch{Device: device, Version: current.feed.Version, At: p.clock()}
	stamp := func() {
		header.Set("ETag", etag)
		header.Set("X-Feed-Version", strconv.FormatInt(current.feed.Version, 10))
	}
	confirmed := confirms(r.Header.Values("If-None-Match"), etag)
	if confirmed || len(current.body) == 0 {
		if p.store.Fetched(r.Context(), p.space, feedID, fetch) != nil {
			refuse(w, http.StatusServiceUnavailable)
			return
		}
		stamp()
		if confirmed {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		header.Set("Content-Type", contentType)
		refuse(w, http.StatusOK)
		return
	}
	stamp()
	header.Set("Content-Type", contentType)
	header.Set("Content-Length", strconv.Itoa(len(current.body)))
	w.WriteHeader(http.StatusOK)
	last := len(current.body) - 1
	if _, err := w.Write(current.body[:last]); err != nil {
		return
	}
	if err := http.NewResponseController(w).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return
	}
	if p.store.Fetched(r.Context(), p.space, feedID, fetch) != nil {
		return
	}
	w.Write(current.body[last:])
}
