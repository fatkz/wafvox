# AI architecture

This document recommends how the `internal/ai` layer should be connected to the product, based on measured latency, quality and cost values. The source of the measurements is `docs/ai-benchmark.md` and `docs/ai-evaluation.md` (real API, 2026-12-18).

## Invariant principles

1. The model API is not on the synchronous request path. The live allow or reject decision is made only by local, approved rules.
2. A model result can never override a deterministic local rejection and cannot retroactively stop a completed request. The model produces only review marks and suggestions.
3. The model cannot reach the final rule, user authority or a WAF write tool. A draft becomes a rule after server validation, the local rule compiler and the approval of an authorised publisher.
4. The default provider is `local`, external call permission is off and the monthly spending cap is zero. When there is no key, when the model is off or when the budget is exhausted, local security continues unchanged.
5. Only allowlisted, masked and length-limited field text goes out. The field text is given to the model as data, not as instructions.

## Why it cannot be on the synchronous path

| Measurement (decision model, real API) | Value |
|---|---:|
| Warm connection p50 (n=3,924) | 185 ms |
| p95 / p99 / max | 371 ms / 1,261 ms / 4,258 ms |
| Service time p50 | 13.3 ms |
| Cold connection p50 (n=12) | 534 ms |
| Timeouts observed at a 5-second deadline | 14 attempts (network loss period) |
| Score variability on the same input, p95 | 0.11 |

Although the service time is short, the end-to-end time depends on the network path and the tail reaches seconds. A real loss period occurred during the measurement and the circuit breaker opened. If this behaviour is moved onto the request path the local p99 target cannot be kept. In addition, because the score can change from call to call, it cannot be a blocking reason on its own.

## Recommended flow

```
request ──► local rules (synchronous, deterministic) ──► allow / reject
                │
                └─ sampler (uncertain events + random allows, share is configurable)
                        │
                        ▼
                bounded queue (jobs are dropped when the cap is reached)
                        │
                        ▼
        background worker
          1. ai.Masker        allowlist, length limit, secret and IP masking
          2. ai.MemoClassifier local memo for the same masked input
          3. ai.Guard         concurrency, request and token-per-minute buckets, deadline,
                              bounded retry, circuit breaker, budget ledger
          4. celeris decision client (state + named questions, noul 0–1 validation)
                        │
                        ▼
        review record (score, model version, prompt version, cost, request ID)
                        │
                        ▼
        suggestions screen ──► human assessment ──► (optional) draft request
                                                        │
                                                        ▼
                         celeris draft client (json_schema) ──► ai.DecodeDraft
                                                        │
                                                        ▼
                         local rule compiler ──► authorised publisher approval ──► rule
```

The decision job and the draft job are separate permissions (`Config.AllowDecision`, `Config.AllowDraft`); enabling one does not enable the other. A single `CELERIS_API_KEY` runs both.

## Component decisions and their basis

| Decision | Recommendation | Basis (measurement) |
|---|---|---|
| Call timeout | 3 s for a decision, at most 3 attempts; a job past its deadline is dropped | p99 1.26 s; calls lasting over 5 s were observed, waiting produces no value |
| Circuit breaker | 5 consecutive access errors, open for 30 s, half-open with a single probe call | During the loss period 65 jobs were rejected without reaching the provider; the queue did not clog |
| Connection | A single tuned `http.Transport`, keep-alive, 240 s idle time | Warm 187 ms, cold 534 ms |
| HTTP version | HTTP/2 by default | No meaningful difference from HTTP/1.1 was measured |
| Concurrency | 4–8 for decisions, 2 for drafts | Latency did not degrade at 8 concurrent calls (31 requests/s) |
| Rate share | At most 40% of the documented per-minute limit, shared between organisations and workers | With a share of 600 requests/min, 347 calls at 10.8 requests/s had 0 errors; no 429 was observed |
| Prompt | Detailed version, single question | Test F1 0.945, false negative rate 0.020; one million requests 1.63 USD |
| Additional questions | In the same call, only if a separate signal is needed | Three questions use 64% more tokens than one question; the F1 of the main question did not increase (0.924) |
| Local memo | On; the key includes the policy, the field, the masked text and the questions | A memo hit takes 0.002 ms and costs 0; it also removes score variability |
| Threshold | Per policy, with the organisation's own labels; 0.10–0.70 goes to human review | 25% of the samples in the 0.10–0.30 range and 35% of those in the 0.30–0.70 range are labelled as violations; the score is not a calibrated probability |
| Fields to sample | Narrow-meaning fields (search, page, sort, name, file name, address, structured body) | The false positive rate in these fields is 0.034 |
| Fields not to sample | Code and free-text fields | The false positive rate is 0.379 in the code field and 0.308 in the forum |
| Draft validation | Schema-constrained output + `ai.DecodeDraft` on the server + local compiler + human approval | With the contradictory description and the standard prompt, the draft failed server validation in 9 of 10 attempts; in 8 of the 8 attempts whose rejection reason was recorded, the reason was a reversed number bound |
| Draft prompt | Standard (long, fixed) instructions | Resisted injection 5/5; the short prompt suggested a `publish` parameter in 1 attempt; thanks to the cache it is not more expensive |
| Budget | Durable ledger, worst-case reservation before the call, reconciliation with the usage in the response | 4,287 reconciled calls, 15 unreconciled. The most expensive draft call was 0.00073 USD while the per-call reservation was about 0.0055 USD; the reservation was not exceeded |

## Cost expectation

Calculation with the measured per-request averages (it is a calculation, not a measurement):

| Scenario | Calls / month | Standard prompt | Detailed prompt |
|---|---:|---:|---:|
| 507 decision calls per minute (the 0.1% sampling example in the specification) | 21,902,400 | ≈ 21.84 USD | ≈ 35.59 USD |
| 50 decision calls per minute | 2,160,000 | ≈ 2.15 USD | ≈ 3.51 USD |
| 1,000 drafts per month | 1,000 | ≈ 0.40 USD | – |

507 calls per minute is 34% of the documented limit of 1,500 requests/min and is within the 40% share; retries and other workers share the same share. This calculation is not a detection rate or performance guarantee.

## Privacy boundary

- `ai.Masker` accepts only the configured field names; it rejects fields whose name suggests a password, key, cookie, session or authorisation even if they are on the allowlist.
- Password and token pairs inside the value, `Authorization` and `Cookie` lines, known key formats, JWTs, long hexadecimal and opaque strings and private key blocks are removed. Raw IP addresses are replaced with a class label (`[ip:loopback]`, `[ip:private]`, `[ip:link-local]`, `[ip:public]`); this way the SSRF context is preserved but the address does not leave.
- `ai.ClassifyRequest.Value` accepts only the `ai.Masked` type; this type cannot be produced outside the masker. Unmasked text reaching the provider is prevented at compile time.
- Files and images are not sent out.
- The provider's retention of samples from prompts and responses can be turned off with a Console setting; because the setting cannot be verified through the API, the product should show it as a user declaration and `AllowDecision` should not be enabled without the organisation's approval. The retention period could not be verified in the official documentation (`docs/celeris-integration.md`).

## Behaviour on failure

| Case | Client | Product |
|---|---|---|
| No key | `celeris.New` returns an error | `local` provider; the panel and local rules work |
| 401 | `ErrUnauthorized`, the affected model halts (`Guard.Halted`) | The connection is shown as "off"; `Guard.Resume` with a new key |
| 402 | `ErrPaymentRequired`, the model halts | Spending stops and the administrator is alerted; no automatic balance top-up |
| 429 | `ErrRateLimited{RetryAfter}`, `Retry-After` is the base wait | The job is not put back on the queue; it is dropped if its deadline passes |
| Network error, timeout, 5xx | `ErrUnavailable`, bounded retry, circuit breaker | The review job is recorded as "could not be done" |
| Malformed or out-of-schema response | `ErrInvalidResponse`, no retry | The review job is recorded as failed; no score is stored |
| Budget exhausted or cap 0 | `ErrBudgetExceeded`, no network call | Local security continues; budget warning in the panel |
| Queue full | `ErrQueueFull` | The sample is dropped and the counter increases |

## Exported Go API

Package `wafcore/internal/ai`:

```go
type Drafter interface {
    Draft(ctx context.Context, req DraftRequest) (DraftResult, error)
}
type Classifier interface {
    Classify(ctx context.Context, req ClassifyRequest) (Classification, error)
}

type DraftRequest struct{ Method, Path, Description string }
type DraftResult struct{ Draft PolicyDraft; Usage Usage }
type PolicyDraft struct{ Parameters []ParameterDraft; Ambiguities []string }
type ParameterDraft struct {
    Name string; Location Location; Type ParamType; Required, Multi bool
    MinLength, MaxLength *int; MinNumber, MaxNumber *float64; Enum []string
    ForbiddenContent []ContentClass; PositiveExamples, NegativeExamples []string
}

type ClassifyRequest struct{ Endpoint EndpointContext; Field FieldContext; Value Masked; Questions []Question }
type EndpointContext struct{ PolicyID, Method, Path, Purpose string }
type FieldContext struct{ Name string; Location Location; Type ParamType; Description string }
type Question struct{ Name, Statement, WhenTrue, WhenFalse string }
type Classification struct{ Scores map[string]float64; Usage Usage }

type Usage struct {
    Provider, Model string
    InputTokens, CachedInputTokens, OutputTokens int64
    CostNanoUSD int64
    Latency, ServerProcessing, ConnectTime time.Duration
    RequestID string
    Attempts int
    ConnReused, FromMemo bool
}
func (u Usage) CostMicroUSD() float64

var ErrUnauthorized, ErrPaymentRequired, ErrUnavailable, ErrInvalidResponse, ErrBadRequest,
    ErrBudgetExceeded, ErrCircuitOpen, ErrQueueFull, ErrExternalDisabled,
    ErrFieldNotAllowed, ErrSensitiveField error
type ErrRateLimited struct{ RetryAfter time.Duration }
type ProviderError struct{ Kind error; Status int; Code, RequestID, Detail string; ChargeUnknown bool }

func DraftSchema() json.RawMessage
func DecodeDraft(data []byte) (PolicyDraft, error)
func (d PolicyDraft) Validate() error
func (p ParameterDraft) Accepts(value string) bool
func DefaultQuestions() []Question
func ValidateQuestions(questions []Question) error
func ValidateDraftRequest(req DraftRequest) error
func ValidateClassifyRequest(req ClassifyRequest) error

type MaskConfig struct{ AllowedFields []string; MaxRunes int }
func NewMasker(cfg MaskConfig) (*Masker, error)
func (m *Masker) Mask(field, value string) (Masked, error)
func SensitiveFieldName(name string) bool

type BudgetConfig struct{ MonthlyCapNanoUSD, LifetimeCapNanoUSD int64; ReservationTTL time.Duration }
func OpenLedger(path string, cfg BudgetConfig, clock Clock) (*Ledger, error)
func (l *Ledger) Reserve(model string, worstNanoUSD int64) (Reservation, error)
func (l *Ledger) Commit(r Reservation, usage Usage) error
func (l *Ledger) CommitWorstCase(r Reservation) error
func (l *Ledger) Release(r Reservation) error
func (l *Ledger) Snapshot() (LedgerSnapshot, error)

type GuardConfig struct {
    MaxConcurrent, MaxQueued int
    RequestsPerMinute float64; Burst int
    InputTokensPerMinute, OutputTokensPerMinute float64
    CallTimeout time.Duration
    Retry RetryPolicy; Breaker BreakerConfig
}
type RetryPolicy struct{ MaxAttempts int; BaseDelay, MaxDelay time.Duration; Jitter func() float64 }
type BreakerConfig struct{ FailureThreshold int; OpenFor time.Duration }
type CallSpec struct{ Model string; WorstNanoUSD int64; InputTokens, MaxOutputTokens int }
func NewGuard(cfg GuardConfig, ledger *Ledger, clock Clock) *Guard
func (g *Guard) Do(ctx context.Context, spec CallSpec, call func(context.Context) (Usage, error)) (Usage, error)
func (g *Guard) Halted() error
func (g *Guard) Resume()
func (g *Guard) Queued() int
func (g *Guard) BreakerState() BreakerState

func NewConcurrencyLimiter(n int) *ConcurrencyLimiter
func NewTokenBucket(perSecond float64, burst int, clock Clock) *TokenBucket
func Retry(ctx context.Context, clock Clock, policy RetryPolicy, fn func(context.Context, int) error) error
func NewBreaker(cfg BreakerConfig, clock Clock) *Breaker

type MemoConfig struct{ Capacity int; TTL time.Duration }
func NewMemoClassifier(inner Classifier, cfg MemoConfig, clock Clock) Classifier

func NewSecret(value string) Secret
func SystemClock() Clock
```

Package `wafcore/internal/ai/celeris`:

```go
const ProviderName, ModelDraft, ModelDecision = "celeris", "celeris-1", "celeris-1.1-decision"

type Config struct {
    APIKey        ai.Secret
    Ledger        *ai.Ledger
    Settings      Settings
    Transport     http.RoundTripper
    Clock         ai.Clock
    Logger        *slog.Logger
    AllowDraft    bool
    AllowDecision bool
    RateShare     float64
    Draft         ModelConfig
    Decision      ModelConfig
}
type ModelConfig struct {
    MaxConcurrent, MaxQueued, Burst int
    CallTimeout     time.Duration
    Retry           ai.RetryPolicy
    Breaker         ai.BreakerConfig
    MaxOutputTokens int
    Instructions    string
}
func New(cfg Config) (*Client, error)
func (c *Client) Drafter() ai.Drafter
func (c *Client) Classifier() ai.Classifier
func (c *Client) DraftGuard() *ai.Guard
func (c *Client) DecisionGuard() *ai.Guard
func (c *Client) EstimateDraft(req ai.DraftRequest) (int64, error)
func (c *Client) EstimateClassify(req ai.ClassifyRequest) (int64, error)
func (c *Client) CloseIdleConnections()

type TransportConfig struct {
    MaxConnsPerHost int
    IdleConnTimeout, DialTimeout, TLSHandshakeTimeout, ResponseHeaderTimeout time.Duration
    DisableHTTP2 bool
}
func NewTransport(cfg TransportConfig) *http.Transport

type Settings struct{ CheckedAt string; Sources map[string]string; Models map[string]ModelSettings }
type ModelSettings struct {
    Price ai.Price; RequestsPerMinute int
    InputTokensPerMinute, OutputTokensPerMinute int64; ContextTokens int
}
func DefaultSettings() Settings
func ParseSettings(data []byte) (Settings, error)
```

Package `wafcore/internal/ai/local`: `func New() *Provider`; `*Provider` implements both the `ai.Drafter` and the `ai.Classifier` interface and uses neither the network nor a ledger.

Defaults (`celeris.New`): `RateShare` 0.4; for drafts concurrency 2, queue 16, deadline 20 s, `max_tokens` 1,500; for decisions concurrency 8, queue 256, deadline 3 s; retry 3 attempts, 200 ms base, 5 s ceiling; circuit breaker 5 errors, 30 s. If no `Ledger` is given or the cap is 0, every call is rejected with `ErrBudgetExceeded` without using the network.

Example of wiring into the control plane:

```go
ledger, err := ai.OpenLedger(path, ai.BudgetConfig{MonthlyCapNanoUSD: capNano}, nil)
client, err := celeris.New(celeris.Config{
    APIKey:        ai.NewSecret(key),
    Ledger:        ledger,
    AllowDraft:    orgAllowsDraft,
    AllowDecision: orgAllowsDecision,
})
classifier := ai.NewMemoClassifier(client.Classifier(), ai.MemoConfig{Capacity: 4096, TTL: 10 * time.Minute}, nil)
masked, err := masker.Mask(field, value)
result, err := classifier.Classify(ctx, ai.ClassifyRequest{Endpoint: endpoint, Field: fieldCtx, Value: masked, Questions: ai.DefaultQuestions()})
```

## Remaining work

| Work | Status |
|---|---|
| Connect the product's local rule engine to the `LocalJudge` interface and run the "local only" versus "local + AI" comparison | NOT_RUN |
| Control plane wiring: organisation permission, retention, per-organisation spending cap and ledger, recommendations screen | done in stage 11 and stage 14, see [background AI review](ai-review.md) |
| Sampler and background queue | done in stage 11 (`internal/sampler` on the agent, `internal/control/review` on the control plane) |
| Shared ledger for a multi-replica installation (currently file + lock, single host) | not done |
| Convert the ledger write to batched reservation for high rates (per-call overhead p50 11 ms) | not done |
| Latency measurement from a location close to the service region | not measured |
| Observation of a natural 429, 402, 5xx | not observed; contract test only |
| Optional Jev 1.16 benchmark adapter | implemented from the official documentation for `aieval` only; not exercised against the live service (no key, no spending), see [AI evaluation](ai-evaluation.md) |
| Acceptance evidence inside a container | done: the stage 11 gate runs these packages in the `gotools` and `tester` containers |
