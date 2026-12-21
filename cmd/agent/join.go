package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"wafcore/internal/agentlink"
	"wafcore/internal/buildinfo"
	credentials "wafcore/internal/enroll"
)

const (
	joinBaseDelay   = 2 * time.Second
	joinMaxDelay    = 5 * time.Minute
	joinMaxFloor    = 15 * time.Minute
	joinRecheck     = 15 * time.Second
	joinFileLimit   = 4096
	joinNameLimit   = 80
	joinCallTimeout = 20 * time.Second
)

var errJoinFile = errors.New("join token file is not usable")

var errJoinRefused = errors.New("join token was refused, waiting for a new one")

type joiner struct {
	file     string
	dir      string
	name     string
	version  string
	out      io.Writer
	join     func(ctx context.Context, token, name, version string) (*agentlink.Identity, error)
	now      func() time.Time
	jitter   func() float64
	failures int
	said     string
	refused  [sha256.Size]byte
	retryAt  time.Time
	attempts atomic.Uint64
	refusals atomic.Uint64
}

func newJoiner(link agentlink.Link, out io.Writer) *joiner {
	file := os.Getenv("AGENT_JOIN_TOKEN_FILE")
	if file == "" {
		return nil
	}
	host, _ := os.Hostname()
	return &joiner{file: file, dir: stateDir(), name: joinName(os.Getenv("AGENT_NAME"), host), version: buildinfo.Version, out: out, join: link.Join, now: time.Now, jitter: rand.Float64}
}

func joinDelay(failures int, jitter float64, floor time.Duration) time.Duration {
	if failures < 1 {
		failures = 1
	}
	base := joinMaxDelay
	if failures < 9 {
		base = min(joinBaseDelay<<(failures-1), joinMaxDelay)
	}
	delay := base/2 + time.Duration(jitter*float64(base/2))
	if delay < floor {
		delay = min(floor, joinMaxFloor)
	}
	return delay
}

func joinName(configured, host string) string {
	text := strings.TrimSpace(configured)
	if text == "" {
		text = host
	}
	var out strings.Builder
	count := 0
	for _, r := range strings.TrimSpace(text) {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if count == joinNameLimit {
			break
		}
		out.WriteRune(r)
		count++
	}
	if name := strings.TrimSpace(out.String()); name != "" {
		return name
	}
	return "agent"
}

func (j *joiner) valid(id *agentlink.Identity, err error) bool {
	return err == nil && id != nil && j.now().Before(id.NotAfter)
}

func (j *joiner) ensure(ctx context.Context, loaded *agentlink.Identity, err error) (*agentlink.Identity, time.Duration, error) {
	if j.valid(loaded, err) {
		return loaded, 0, nil
	}
	return j.attempt(ctx)
}

func (j *joiner) say(kind, line string) {
	if kind != j.said {
		fmt.Fprintln(j.out, line)
	}
	j.said = kind
}

func (j *joiner) read() (string, [sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	file, err := os.Open(j.file)
	if err != nil {
		j.say("unreadable", "join token file "+j.file+" could not be read, checking again every "+joinRecheck.String())
		return "", digest, errJoinFile
	}
	data, err := io.ReadAll(io.LimitReader(file, joinFileLimit))
	file.Close()
	text := strings.TrimSpace(string(data))
	if _, _, ok := credentials.ParseJoinToken(text); err != nil || !ok {
		j.say("malformed", "join token file "+j.file+" does not hold a join token, checking again every "+joinRecheck.String())
		return "", digest, errJoinFile
	}
	return text, sha256.Sum256([]byte(text)), nil
}

func (j *joiner) attempt(ctx context.Context) (*agentlink.Identity, time.Duration, error) {
	token, digest, err := j.read()
	if err != nil {
		return nil, joinRecheck, err
	}
	now := j.now()
	if digest == j.refused && now.Before(j.retryAt) {
		return nil, joinRecheck, errJoinRefused
	}
	if j.said == "" || j.said == "unreadable" || j.said == "malformed" {
		j.say("joining", "no valid agent identity in "+j.dir+", joining with the token in "+j.file)
	}
	j.attempts.Add(1)
	limited, cancel := context.WithTimeout(ctx, joinCallTimeout)
	id, err := j.join(limited, token, j.name, j.version)
	cancel()
	if err == nil {
		if saveErr := id.Save(j.dir); saveErr != nil {
			err = errors.New("joined identity could not be saved in " + j.dir)
		}
	}
	if err == nil {
		j.failures, j.said, j.refused, j.retryAt = 0, "", [sha256.Size]byte{}, time.Time{}
		fmt.Fprintf(j.out, "agent joined with the token in %s, identity %s, site %s, certificate expires %s\n", j.file, id.AgentID, id.Hostname, id.NotAfter.UTC().Format(time.RFC3339))
		return id, 0, nil
	}
	j.failures++
	var refusal *agentlink.Rejected
	switch {
	case errors.As(err, &refusal) && refusal.Status == 403:
		j.refusals.Add(1)
		j.refused, j.retryAt = digest, now.Add(joinMaxDelay)
		j.say("refused", "join token in "+j.file+" was refused by the control plane: it is unknown, expired, revoked or used up; create a new join token and replace the file, the agent checks the file every "+joinRecheck.String()+" and retries the same token every "+joinMaxDelay.String())
		return nil, joinRecheck, err
	case errors.As(err, &refusal) && refusal.Status == 429:
		pause := joinDelay(j.failures, j.jitter(), max(refusal.RetryAfter, 30*time.Second))
		j.say("limited", "join attempts are rate limited by the control plane, retrying with backoff")
		return nil, pause, err
	}
	pause := joinDelay(j.failures, j.jitter(), 0)
	j.say("failed:"+err.Error(), "join failed: "+strings.ReplaceAll(err.Error(), token, "[join token]")+", retrying with backoff up to "+joinMaxDelay.String())
	return nil, pause, err
}

func (j *joiner) WriteMetrics(w io.Writer) {
	fmt.Fprintf(w, "waf_agent_join_attempts_total %d\nwaf_agent_join_refusals_total %d\n", j.attempts.Load(), j.refusals.Load())
}
