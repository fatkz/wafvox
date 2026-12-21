package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"wafcore/internal/engine"
	"wafcore/internal/modelwire"
	"wafcore/internal/sampler"
	"wafcore/internal/telemetry"
)

const (
	ModelObserve = "observe"
	ModelEnforce = "enforce"

	ModelScopeAllowed = "allowed"
	ModelScopeAll     = "all"

	ModelScored      = "scored"
	ModelUnavailable = "unavailable"
	ModelRefused     = "refused"
	ModelBusy        = "busy"
	ModelPaused      = "paused"
	ModelUnjudged    = "unjudged"

	ModelClassTransport    = "transport"
	ModelClassCanceled     = "canceled"
	ModelClassRejected     = "rejected"
	ModelClassInvalidReply = "invalid_reply"
	ModelClassIdentity     = "identity"
	ModelClassGate         = "gate"

	ReasonModelContradiction = "MODEL_CONTRADICTION"
	ReasonModelUnjudged      = "MODEL_UNJUDGED"
	RuleModelDecision        = "model-decision-v1"

	modelRefusalUnknown = "REFUSED"
	modelRefusalHold    = 5 * time.Second
	modelPauseBase      = time.Second
	modelPauseCap       = 30 * time.Second
	modelPauseAfter     = 3
	modelLogBuffer      = 1024
)

const (
	judgeForwarded = iota
	judgeBlocked
	judgeWouldBlock
	judgeUnavailable
	judgeBusy
	judgeRefused
	judgeNotEligible
	judgeLocalBlock
	judgePaused
	judgeUnjudged
	judgeWouldUnjudged
	judgeResults
)

var judgeResultLabels = [judgeResults]string{"forwarded", "blocked", "would_block", "unavailable", "busy", "refused", "not_eligible", "local_block", "paused", "unjudged", "would_unjudged"}

const (
	fieldAsked = iota
	fieldPartial
	fieldUnusable
	fieldOverLimit
	fieldMasked
	fieldResults
)

var fieldResultLabels = [fieldResults]string{"asked", "partial", "unusable", "over_limit", "masked"}

const (
	sampleAsked = iota
	sampleScored
	sampleUnavailable
	sampleResults
)

var sampleResultLabels = [sampleResults]string{"asked", "scored", "unavailable"}

const (
	gatePermitted = iota
	gateRefused
	gateFailed
	gateResults
)

var gateResultLabels = [gateResults]string{"permitted", "refused", "failed"}

var judgeClasses = [...]string{
	modelwire.ClassBudget, modelwire.ClassRateLimited, modelwire.ClassTimeout, modelwire.ClassProvider, modelwire.ClassInvalid, modelwire.ClassInternal,
	ModelClassTransport, ModelClassCanceled, ModelClassRejected, ModelClassInvalidReply, ModelClassIdentity, ModelClassGate,
}

var refusalCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

type Inliner interface {
	Inline(c *sampler.Candidate, fields, samples int) sampler.Inlined
}

type Judge struct {
	Mode        string
	Scope       string
	Threshold   float64
	MaxFields   int
	Concurrency int
	Timeout     time.Duration
	Samples     Inliner
	Ask         func(ctx context.Context, in modelwire.Request) (modelwire.Reply, error)
	Log         io.Writer
	Now         func() time.Time
	RefusalHold time.Duration
	PauseBase   time.Duration
	PauseCap    time.Duration
}

type JudgeFailure struct {
	Class string
}

func (f *JudgeFailure) Error() string {
	return "model decision is not available (" + f.Class + ")"
}

type ModelDecision struct {
	Mode          string  `json:"mode"`
	Scope         string  `json:"scope"`
	Asked         int     `json:"asked"`
	Fields        int     `json:"fields"`
	Partial       bool    `json:"partial"`
	PartialReason string  `json:"partial_reason,omitempty"`
	PartialField  string  `json:"partial_field,omitempty"`
	Masked        int     `json:"masked"`
	State         string  `json:"state"`
	Class         string  `json:"class,omitempty"`
	Score         float64 `json:"score"`
	Field         string  `json:"field,omitempty"`
	Threshold     float64 `json:"threshold"`
	WouldBlock    bool    `json:"would_block"`
	Blocked       bool    `json:"blocked"`
	WaitNS        int64   `json:"wait_ns"`
}

type JudgeStats struct {
	Mode        string            `json:"mode"`
	Scope       string            `json:"scope"`
	Threshold   float64           `json:"threshold"`
	MaxFields   int               `json:"max_fields"`
	Concurrency int               `json:"concurrency"`
	TimeoutMS   int64             `json:"timeout_ms"`
	Waiting     int               `json:"waiting"`
	Permitted   bool              `json:"permitted"`
	Paused      bool              `json:"paused"`
	Requests    map[string]uint64 `json:"requests"`
	Fields      map[string]uint64 `json:"fields"`
	Samples     map[string]uint64 `json:"samples"`
	GateChecks  map[string]uint64 `json:"gate_checks"`
	Unavailable map[string]uint64 `json:"unavailable"`
	Pauses      uint64            `json:"pauses"`
	LogFailures uint64            `json:"log_failures"`
}

type judgedField struct {
	Field   string  `json:"field"`
	State   string  `json:"state"`
	Score   float64 `json:"score"`
	Class   string  `json:"class,omitempty"`
	Windows int     `json:"windows"`
	Asked   int     `json:"asked"`
	Masked  bool    `json:"masked"`
	Partial bool    `json:"partial"`
	Reason  string  `json:"reason,omitempty"`
}

type judgement struct {
	model  ModelDecision
	fields []judgedField
	action string
	would  string
	origin string
	reason string
	logged bool
}

type judgeLine struct {
	At               time.Time     `json:"at"`
	RequestID        string        `json:"request_id"`
	DecisionID       string        `json:"decision_id"`
	RouteID          string        `json:"route_id"`
	PolicyVersion    string        `json:"policy_version"`
	Method           string        `json:"method"`
	Mode             string        `json:"mode"`
	Scope            string        `json:"scope"`
	LocalAction      string        `json:"local_action"`
	LocalWouldAction string        `json:"local_would_action"`
	LocalOrigin      string        `json:"local_origin"`
	LocalReason      string        `json:"local_reason"`
	Asked            int           `json:"asked"`
	FieldsAsked      int           `json:"fields_asked"`
	Partial          bool          `json:"partial"`
	PartialReason    string        `json:"partial_reason,omitempty"`
	PartialField     string        `json:"partial_field,omitempty"`
	Masked           int           `json:"masked"`
	State            string        `json:"state"`
	Class            string        `json:"class,omitempty"`
	Fields           []judgedField `json:"fields"`
	Score            float64       `json:"score"`
	Threshold        float64       `json:"threshold"`
	WouldBlock       bool          `json:"would_block"`
	Action           string        `json:"action"`
	HTTPStatus       int           `json:"http_status"`
	WaitMS           float64       `json:"wait_ms"`
}

type lineLog struct {
	out    io.Writer
	lines  chan []byte
	syncs  chan chan struct{}
	failed atomic.Uint64
}

func newLineLog(out io.Writer) *lineLog {
	l := &lineLog{out: out, lines: make(chan []byte, modelLogBuffer), syncs: make(chan chan struct{})}
	go l.run()
	return l
}

func (l *lineLog) write(line []byte) {
	if _, err := l.out.Write(line); err != nil {
		l.failed.Add(1)
	}
}

func (l *lineLog) run() {
	for {
		select {
		case line := <-l.lines:
			l.write(line)
		case done := <-l.syncs:
			for pending := true; pending; {
				select {
				case line := <-l.lines:
					l.write(line)
				default:
					pending = false
				}
			}
			close(done)
		}
	}
}

func (l *lineLog) offer(line []byte) {
	select {
	case l.lines <- line:
	default:
		l.failed.Add(1)
	}
}

func (l *lineLog) flush(ctx context.Context) bool {
	done := make(chan struct{})
	select {
	case l.syncs <- done:
	case <-ctx.Done():
		return false
	}
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}

type judgeGate struct {
	mu           sync.Mutex
	permitted    bool
	checking     bool
	refusal      string
	refusedUntil time.Time
	failures     int
	level        int
	probing      bool
	pausedUntil  time.Time
	pauseClass   string
}

type judge struct {
	cfg     Judge
	slots   chan struct{}
	gate    judgeGate
	log     *lineLog
	results [judgeResults]atomic.Uint64
	fields  [fieldResults]atomic.Uint64
	samples [sampleResults]atomic.Uint64
	checks  [gateResults]atomic.Uint64
	classes [len(judgeClasses)]atomic.Uint64
	pauses  atomic.Uint64
	wait    *telemetry.Histogram
}

func newJudge(cfg Judge) (*judge, error) {
	switch {
	case cfg.Mode != ModelObserve && cfg.Mode != ModelEnforce:
		return nil, errors.New("model decision mode must be observe or enforce")
	case cfg.Scope != ModelScopeAllowed && cfg.Scope != ModelScopeAll:
		return nil, errors.New("model decision scope must be allowed or all")
	case !(cfg.Threshold > 0 && cfg.Threshold <= 1):
		return nil, errors.New("model decision threshold must be above 0 and at most 1")
	case cfg.MaxFields < 1 || cfg.MaxFields > modelwire.MaxSamples:
		return nil, fmt.Errorf("model decision field limit must be from 1 to %d", modelwire.MaxSamples)
	case cfg.Concurrency < 1:
		return nil, errors.New("model decision concurrency must be at least 1")
	case cfg.Timeout <= 0:
		return nil, errors.New("model decision timeout must be positive")
	case cfg.Samples == nil || cfg.Ask == nil:
		return nil, errors.New("model decision needs a sample builder and a control plane call")
	case cfg.RefusalHold < 0 || cfg.PauseBase < 0 || cfg.PauseCap < 0:
		return nil, errors.New("model decision holds must not be negative")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RefusalHold == 0 {
		cfg.RefusalHold = modelRefusalHold
	}
	if cfg.PauseBase == 0 {
		cfg.PauseBase = modelPauseBase
	}
	if cfg.PauseCap == 0 {
		cfg.PauseCap = modelPauseCap
	}
	if cfg.PauseCap < cfg.PauseBase {
		cfg.PauseCap = cfg.PauseBase
	}
	j := &judge{cfg: cfg, slots: make(chan struct{}, cfg.Concurrency), wait: telemetry.NewHistogram(telemetry.LatencyBounds)}
	if cfg.Log != nil {
		j.log = newLineLog(cfg.Log)
	}
	return j, nil
}

func judgeClass(name string) (int, string) {
	for index, known := range judgeClasses {
		if known == name {
			return index, known
		}
	}
	return judgeClass(modelwire.ClassInternal)
}

func pausing(class string) bool {
	switch class {
	case ModelClassTransport, modelwire.ClassTimeout, ModelClassRejected, ModelClassIdentity, modelwire.ClassProvider, modelwire.ClassInternal, ModelClassInvalidReply:
		return true
	}
	return false
}

func failureClass(ctx, limited context.Context, err error) string {
	var failed *JudgeFailure
	switch {
	case ctx.Err() != nil:
		return ModelClassCanceled
	case limited.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		return modelwire.ClassTimeout
	case errors.As(err, &failed):
		_, class := judgeClass(failed.Class)
		return class
	}
	return ModelClassTransport
}

func (g *judgeGate) held(now time.Time) (string, string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case now.Before(g.pausedUntil) || g.level > 0 && g.probing:
		return ModelPaused, g.pauseClass, false
	case g.level > 0:
		g.probing = true
		return "", "", true
	case g.refusal != "" && now.Before(g.refusedUntil):
		return ModelRefused, g.refusal, false
	}
	return "", "", false
}

func (g *judgeGate) enter() (bool, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.permitted {
		return true, false
	}
	if g.checking {
		return false, false
	}
	g.checking = true
	return false, true
}

func (g *judgeGate) release() {
	g.mu.Lock()
	g.checking = false
	g.mu.Unlock()
}

func (g *judgeGate) unprobe() {
	g.mu.Lock()
	g.probing = false
	g.mu.Unlock()
}

func (j *judge) permit() {
	g := &j.gate
	g.mu.Lock()
	g.permitted, g.refusal = true, ""
	g.mu.Unlock()
}

func (j *judge) succeed() {
	g := &j.gate
	g.mu.Lock()
	g.failures, g.level, g.probing, g.pausedUntil = 0, 0, false, time.Time{}
	g.mu.Unlock()
}

func (j *judge) refuse(code string) {
	g := &j.gate
	g.mu.Lock()
	g.permitted, g.refusal, g.refusedUntil = false, code, j.cfg.Now().Add(j.cfg.RefusalHold)
	g.failures, g.level, g.probing, g.pausedUntil = 0, 0, false, time.Time{}
	g.mu.Unlock()
}

func (j *judge) fail(class string, probe bool) {
	if !pausing(class) {
		return
	}
	now := j.cfg.Now()
	g := &j.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Before(g.pausedUntil) {
		return
	}
	g.failures++
	if !probe && g.failures < modelPauseAfter {
		return
	}
	g.level++
	pause := j.cfg.PauseBase
	for step := 1; step < g.level && pause < j.cfg.PauseCap; step++ {
		pause *= 2
	}
	if pause > j.cfg.PauseCap {
		pause = j.cfg.PauseCap
	}
	g.failures, g.probing, g.pausedUntil, g.pauseClass = 0, false, now.Add(pause), class
	j.pauses.Add(1)
}

func (j *judge) lacking(out *judgement, class string) {
	out.model.State, out.model.Class = ModelUnavailable, class
	index, _ := judgeClass(class)
	j.classes[index].Add(1)
	j.results[judgeUnavailable].Add(1)
}

func (j *judge) admit(ctx, limited context.Context, id string, out *judgement, probe bool) bool {
	permitted, mine := j.gate.enter()
	if permitted {
		return true
	}
	if !mine {
		j.lacking(out, ModelClassGate)
		return false
	}
	defer j.gate.release()
	out.logged = true
	reply, err := j.cfg.Ask(limited, modelwire.Request{RequestID: id, WaitMS: modelwire.Remaining(limited)})
	switch {
	case err != nil:
		class := failureClass(ctx, limited, err)
		j.fail(class, probe)
		j.checks[gateFailed].Add(1)
		j.lacking(out, class)
	case reply.Refused != "":
		code := reply.Refused
		if !refusalCode.MatchString(code) {
			code = modelRefusalUnknown
		}
		j.refuse(code)
		j.checks[gateRefused].Add(1)
		out.model.State, out.model.Class = ModelRefused, code
		j.results[judgeRefused].Add(1)
	case len(reply.Verdicts) != 0:
		j.fail(ModelClassInvalidReply, probe)
		j.checks[gateFailed].Add(1)
		j.lacking(out, ModelClassInvalidReply)
	default:
		j.permit()
		j.checks[gatePermitted].Add(1)
		return true
	}
	return false
}

func (j *judge) unjudged(out *judgement, d engine.Decision, enforce bool) engine.Decision {
	out.model.State, out.model.Class, out.model.WouldBlock = ModelUnjudged, ModelUnjudged, true
	if !enforce {
		j.results[judgeWouldUnjudged].Add(1)
		return d
	}
	out.model.Blocked = true
	d.Action, d.WouldAction, d.Origin, d.Severity = engine.ActionBlock, engine.ActionBlock, engine.OriginSecurity, engine.SeverityMedium
	d.ReasonCode, d.RuleID, d.Field, d.ClientStatus = ReasonModelUnjudged, RuleModelDecision, out.model.PartialField, http.StatusForbidden
	j.results[judgeUnjudged].Add(1)
	return d
}

func (j *judge) consult(ctx context.Context, snap *engine.Snapshot, req *engine.Request, d engine.Decision, method string, received int, eligible bool) (engine.Decision, *judgement) {
	passed := d.Action == engine.ActionAllow && d.WouldAction == engine.ActionAllow
	if !eligible || d.Action == engine.ActionRateLimit || !passed && j.cfg.Scope != ModelScopeAll {
		j.results[judgeNotEligible].Add(1)
		return d, nil
	}
	view, ok := snap.Review(req, d)
	if !ok {
		j.results[judgeNotEligible].Add(1)
		return d, nil
	}
	c := candidate(view, d, method, received)
	if _, offered := sampler.Reviewable(&c, 0); offered == 0 {
		j.results[judgeNotEligible].Add(1)
		return d, nil
	}
	out := &judgement{
		model:  ModelDecision{Mode: j.cfg.Mode, Scope: j.cfg.Scope, Threshold: j.cfg.Threshold},
		action: d.Action, would: d.WouldAction, origin: d.Origin, reason: d.ReasonCode,
	}
	state, class, probe := j.gate.held(j.cfg.Now())
	if state != "" {
		out.model.State, out.model.Class = state, class
		if state == ModelPaused {
			j.results[judgePaused].Add(1)
		} else {
			j.results[judgeRefused].Add(1)
		}
		return d, out
	}
	if probe {
		defer j.gate.unprobe()
	}
	select {
	case j.slots <- struct{}{}:
	default:
		out.model.State, out.model.Class = ModelBusy, ModelBusy
		j.results[judgeBusy].Add(1)
		return d, out
	}
	defer func() { <-j.slots }()
	begin := time.Now()
	limited, cancel := context.WithTimeout(ctx, j.cfg.Timeout)
	defer cancel()
	if !j.admit(ctx, limited, req.ID, out, probe) {
		out.model.WaitNS = int64(time.Since(begin))
		return d, out
	}
	out.logged = true
	enforce := passed && j.cfg.Mode == ModelEnforce && d.Mode == engine.ModeEnforce
	inlined := j.cfg.Samples.Inline(&c, j.cfg.MaxFields, modelwire.MaxSamples)
	samples := inlined.Samples
	out.fields = make([]judgedField, len(inlined.Fields))
	automatic := make([]bool, len(inlined.Fields))
	waiting, known := false, false
	for position, item := range inlined.Fields {
		field := judgedField{State: ModelUnavailable, Class: modelwire.ClassInvalid, Windows: item.Windows, Masked: item.Masked, Partial: !item.Complete, Reason: item.Reason}
		if item.Index >= 0 && item.Index < len(c.Params) {
			field.Field = c.Params[item.Index].Location + "." + c.Params[item.Index].Name
			automatic[position] = c.Params[item.Index].Automatic
		}
		strict := !automatic[position]
		switch item.Reason {
		case "":
		case sampler.InlineNotReady:
			field.Class, waiting = modelwire.ClassInternal, waiting || strict
			j.fields[fieldUnusable].Add(1)
		case sampler.InlineFieldLimit:
			known = known || strict
			j.fields[fieldOverLimit].Add(1)
		case sampler.InlineUnusable:
			known = known || strict
			j.fields[fieldUnusable].Add(1)
		default:
			known = known || strict
		}
		if field.Partial {
			j.fields[fieldPartial].Add(1)
			if !out.model.Partial || out.model.PartialReason == sampler.InlineNotReady && field.Reason != sampler.InlineNotReady {
				out.model.Partial, out.model.PartialReason, out.model.PartialField = true, field.Reason, field.Field
			}
		}
		out.fields[position] = field
	}
	if known && enforce {
		out.model.WaitNS = int64(time.Since(begin))
		return j.unjudged(out, d, true), out
	}
	out.model.Asked = len(samples)
	next := 0
	for position, item := range inlined.Fields {
		field := &out.fields[position]
		field.Asked = item.Sent
		if field.Asked == 0 {
			continue
		}
		out.model.Fields++
		if field.Masked {
			out.model.Masked++
		}
	}
	j.fields[fieldAsked].Add(uint64(out.model.Fields))
	j.fields[fieldMasked].Add(uint64(out.model.Masked))
	refusal, scored, missing := "", 0, ""
	if waiting {
		missing = modelwire.ClassInternal
	}
	if len(samples) > 0 {
		j.samples[sampleAsked].Add(uint64(len(samples)))
		reply, err := j.cfg.Ask(limited, modelwire.Request{RequestID: req.ID, WaitMS: modelwire.Remaining(limited), Samples: samples})
		class := ""
		switch {
		case err != nil:
			class = failureClass(ctx, limited, err)
		case reply.Refused != "":
			if refusal = reply.Refused; !refusalCode.MatchString(refusal) {
				refusal = modelRefusalUnknown
			}
		case len(reply.Verdicts) != len(samples):
			class = ModelClassInvalidReply
		}
		failed := class
		for position := range out.fields {
			field := &out.fields[position]
			if field.Asked == 0 {
				continue
			}
			field.Class = class
			if refusal != "" {
				field.State, field.Class = ModelRefused, refusal
			}
			if class != "" || refusal != "" {
				continue
			}
			judged, lost := 0, ""
			for range field.Asked {
				verdict, sample := reply.Verdicts[next], samples[next]
				next++
				found := ""
				switch {
				case verdict.ID != sample.ID:
					found = ModelClassInvalidReply
				case verdict.State == modelwire.StateScored && verdict.Score >= 0 && verdict.Score <= 1:
					judged++
					if judged == 1 || verdict.Score > field.Score {
						field.Score = verdict.Score
					}
				case verdict.State == modelwire.StateUnavailable:
					_, found = judgeClass(verdict.Class)
				default:
					found = ModelClassInvalidReply
				}
				if found != "" && (lost == "" || lost == modelwire.ClassInvalid) {
					lost = found
				}
			}
			scored += judged
			if lost == "" {
				field.State = ModelScored
				continue
			}
			field.Class = lost
			if failed == "" || !pausing(failed) {
				failed = lost
			}
		}
		switch {
		case refusal != "":
			j.refuse(refusal)
		case scored > 0:
			j.succeed()
		case failed != "":
			j.fail(failed, probe)
		}
		j.samples[sampleScored].Add(uint64(scored))
		if refusal == "" {
			j.samples[sampleUnavailable].Add(uint64(len(samples) - scored))
		}
	}
	wait := time.Since(begin)
	out.model.WaitNS = int64(wait)
	if len(samples) > 0 {
		j.wait.Observe(wait)
	}
	if refusal != "" {
		out.model.State, out.model.Class = ModelRefused, refusal
		j.results[judgeRefused].Add(1)
		return d, out
	}
	top := -1
	for position := range out.fields {
		field := &out.fields[position]
		if field.Asked == 0 {
			continue
		}
		if field.State != ModelScored {
			if field.Class != modelwire.ClassInvalid {
				if missing == "" || missing == modelwire.ClassInternal && waiting {
					missing = field.Class
				}
			} else {
				known = known || !automatic[position]
				if !field.Partial {
					field.Partial, field.Reason = true, modelwire.ClassInvalid
					j.fields[fieldPartial].Add(1)
				}
			}
		}
		if (field.State == ModelScored || field.Score > 0) && (top < 0 || field.Score > out.fields[top].Score) {
			top = position
		}
	}
	out.model.Partial = false
	for position := range out.fields {
		if field := &out.fields[position]; field.Partial && (!out.model.Partial || out.model.PartialReason == sampler.InlineNotReady && field.Reason != sampler.InlineNotReady) {
			out.model.Partial, out.model.PartialReason, out.model.PartialField = true, field.Reason, field.Field
		}
	}
	flagged := false
	if top >= 0 {
		out.model.Score, out.model.Field = out.fields[top].Score, out.fields[top].Field
		flagged = out.model.Score >= j.cfg.Threshold
	}
	switch {
	case flagged && enforce:
		out.model.State, out.model.WouldBlock, out.model.Blocked = ModelScored, true, true
		d.Action, d.WouldAction, d.Origin, d.Severity = engine.ActionBlock, engine.ActionBlock, engine.OriginSecurity, engine.SeverityMedium
		d.ReasonCode, d.RuleID, d.Field, d.ClientStatus = ReasonModelContradiction, RuleModelDecision, out.model.Field, http.StatusForbidden
		j.results[judgeBlocked].Add(1)
	case flagged:
		out.model.State, out.model.WouldBlock = ModelScored, true
		j.results[judgeWouldBlock].Add(1)
	case missing != "":
		j.lacking(out, missing)
	case known:
		d = j.unjudged(out, d, enforce)
	case d.Action == engine.ActionBlock:
		out.model.State = ModelScored
		j.results[judgeLocalBlock].Add(1)
	default:
		out.model.State = ModelScored
		j.results[judgeForwarded].Add(1)
	}
	return d, out
}

func (j *judge) finish(o *judgement, rec *Record, method string) {
	rec.ModelDecision = &o.model
	if j.log == nil || !o.logged {
		return
	}
	fields := o.fields
	if fields == nil {
		fields = []judgedField{}
	}
	line, err := json.Marshal(judgeLine{
		At: rec.At, RequestID: rec.RequestID, DecisionID: rec.DecisionID, RouteID: rec.RouteID, PolicyVersion: rec.PolicyVersion, Method: method,
		Mode: o.model.Mode, Scope: o.model.Scope, LocalAction: o.action, LocalWouldAction: o.would, LocalOrigin: o.origin, LocalReason: o.reason,
		Asked: o.model.Asked, FieldsAsked: o.model.Fields, Partial: o.model.Partial, PartialReason: o.model.PartialReason, PartialField: o.model.PartialField, Masked: o.model.Masked,
		State: o.model.State, Class: o.model.Class, Fields: fields, Score: o.model.Score, Threshold: o.model.Threshold,
		WouldBlock: o.model.WouldBlock, Action: rec.Applied, HTTPStatus: rec.HTTPStatus, WaitMS: float64(o.model.WaitNS/1000) / 1000,
	})
	if err != nil {
		j.log.failed.Add(1)
		return
	}
	j.log.offer(append(line, '\n'))
}

func (j *judge) logFailures() uint64 {
	if j.log == nil {
		return 0
	}
	return j.log.failed.Load()
}

func (j *judge) stats() JudgeStats {
	out := JudgeStats{
		Mode: j.cfg.Mode, Scope: j.cfg.Scope, Threshold: j.cfg.Threshold, MaxFields: j.cfg.MaxFields, Concurrency: j.cfg.Concurrency,
		TimeoutMS: j.cfg.Timeout.Milliseconds(), Waiting: len(j.slots), Pauses: j.pauses.Load(), LogFailures: j.logFailures(),
		Requests: make(map[string]uint64, judgeResults), Fields: make(map[string]uint64, fieldResults), Samples: make(map[string]uint64, sampleResults),
		GateChecks: make(map[string]uint64, gateResults), Unavailable: map[string]uint64{},
	}
	now := j.cfg.Now()
	j.gate.mu.Lock()
	out.Permitted, out.Paused = j.gate.permitted, now.Before(j.gate.pausedUntil)
	j.gate.mu.Unlock()
	for result, label := range judgeResultLabels {
		out.Requests[label] = j.results[result].Load()
	}
	for result, label := range fieldResultLabels {
		out.Fields[label] = j.fields[result].Load()
	}
	for result, label := range sampleResultLabels {
		out.Samples[label] = j.samples[result].Load()
	}
	for result, label := range gateResultLabels {
		out.GateChecks[label] = j.checks[result].Load()
	}
	for index, class := range judgeClasses {
		if count := j.classes[index].Load(); count > 0 {
			out.Unavailable[class] = count
		}
	}
	return out
}

func (j *judge) write(w io.Writer) {
	stats := j.stats()
	fmt.Fprintf(w, "waf_model_decision_info{mode=%q,scope=%q,threshold=%q} 1\n", j.cfg.Mode, j.cfg.Scope, strconv.FormatFloat(j.cfg.Threshold, 'f', -1, 64))
	for _, label := range judgeResultLabels {
		fmt.Fprintf(w, "waf_model_decision_requests_total{result=%q} %d\n", label, stats.Requests[label])
	}
	for _, label := range fieldResultLabels {
		fmt.Fprintf(w, "waf_model_decision_fields_total{result=%q} %d\n", label, stats.Fields[label])
	}
	for _, label := range sampleResultLabels {
		fmt.Fprintf(w, "waf_model_decision_samples_total{result=%q} %d\n", label, stats.Samples[label])
	}
	for _, label := range gateResultLabels {
		fmt.Fprintf(w, "waf_model_decision_gate_checks_total{result=%q} %d\n", label, stats.GateChecks[label])
	}
	for _, class := range judgeClasses {
		if count := stats.Unavailable[class]; count > 0 {
			fmt.Fprintf(w, "waf_model_decision_unavailable_total{class=%q} %d\n", class, count)
		}
	}
	permitted, paused := 0, 0
	if stats.Permitted {
		permitted = 1
	}
	if stats.Paused {
		paused = 1
	}
	fmt.Fprintf(w, "waf_model_decision_permitted %d\nwaf_model_decision_paused %d\n", permitted, paused)
	fmt.Fprintf(w, "waf_model_decision_pauses_total %d\n", stats.Pauses)
	fmt.Fprintf(w, "waf_model_decision_waiting %d\n", stats.Waiting)
	fmt.Fprintf(w, "waf_model_decision_log_failures_total %d\n", stats.LogFailures)
	j.wait.Snapshot().WritePrometheus(w, "waf_model_decision_wait_seconds", "")
}

func (g *Gateway) ModelDecisions() (JudgeStats, bool) {
	if g.judge == nil {
		return JudgeStats{}, false
	}
	return g.judge.stats(), true
}

func (g *Gateway) FlushModelLog(ctx context.Context) bool {
	if g.judge == nil || g.judge.log == nil {
		return true
	}
	return g.judge.log.flush(ctx)
}
