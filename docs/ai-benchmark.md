# AI provider measurements

Every number in this document is taken from `benchmarks/results.json` and `benchmarks/results.csv`. The raw records are under `benchmarks/runs/*.json`.

- Measurement date: 2026-12-18 (local time, UTC+3)
- Date of the price and rate limit table: 2026-12-18 (`internal/ai/celeris/settings.json`)
- Tool: `go run ./cmd/aieval` (`smoke`, `eval`, `bench`, `report`)
- Labels: **real API** = `source: real-api`, **simulation** = `source: simulated-local`. Unless stated otherwise, every number in this document is a real API measurement.
- Measurement point: a development laptop. The time to open a new connection to the API (DNS + TCP + TLS) was measured at p50 353 ms (n=12); this corresponds to a one-way-and-back latency of about 170–175 ms. The numbers are end-to-end values measured from this location; a measurement from a server close to the service region was **not made**.

## Total spending

Source: durable ledger `.local/ai/spend.json` in the repository root (not committed), output of `aieval report`.

| Item | Value |
|---|---:|
| Cap | 0.900000000 USD |
| Total spending (ledger) | 0.033142496 USD |
| Of which reconciled (usage returned by the API) | 0.032916416 USD |
| Of which worst-case assumption (15 timeouts with unknown outcome) | 0.000226080 USD |
| Remaining budget | 0.866857504 USD |

| Model | Reconciled requests | Unreconciled requests | Input tokens | Cached input | Output tokens | Spending |
|---|---:|---:|---:|---:|---:|---:|
| `celeris-1.1-decision` | 4,215 | 15 | 1,198,354 | 0 | 0 | 0.005019496 USD |
| `celeris-1` | 72 | 0 | 56,417 | 26,240 | 30,804 | 0.028123000 USD |

## Decision model latency

Model `celeris-1.1-decision`, endpoint `/celeris-1-decision/v1/systemone`, single question, standard prompt, HTTP/2 and a warm connection unless stated otherwise. Latency is the time from sending the request until the response body has been read completely (ms). Service time is read from the `Server-Timing: processing` header.

| Run | n | Concurrency | min | mean | p50 | p90 | p95 | p99 | max | Service p50 | Service p95 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `bench-latency-h2-long` | 1,000 | 1 | 182 | 205 | 187 | 252 | 259 | 479 | 741 | 13.0 | 25.5 |
| `bench-latency-h2` | 200 | 1 | 181 | 220 | 185 | 260 | 301 | 619 | 1,219 | 13.3 | 28.8 |
| `bench-latency-h1` (HTTP/1.1) | 200 | 1 | 176 | 201 | 180 | 265 | 280 | 373 | 599 | 12.9 | 37.3 |
| `eval-test-standard` | 347 | 4 | 176 | 213 | 180 | 253 | 268 | 930 | 1,262 | 13.0 | 28.4 |
| `eval-test-short` | 347 | 4 | 177 | 214 | 180 | 257 | 269 | 701 | 888 | 12.2 | 13.5 |
| `eval-test-detailed` | 347 | 4 | 176 | 236 | 181 | 272 | 346 | 1,171 | 2,237 | 14.9 | 87.1 |
| `eval-test-standard-q3` (3 questions) | 347 | 4 | 178 | 203 | 182 | 253 | 264 | 517 | 590 | 15.3 | 17.7 |
| `eval-dev-short` (lossy period) | 164 | 4 | 178 | 784 | 288 | 2,092 | 3,205 | 4,253 | 4,258 | 12.9 | 132.5 |
| All decision calls, combined | 3,924 | 1–8 | 172 | 240 | 185 | 263 | 371 | 1,261 | 4,258 | 13.3 | 37.1 |

Reading notes:

- On a warm connection p50 is about 185 ms. About 13 ms of this is service time; the remaining p50 of 172 ms is the client and network share (combined, n=3,924). The latency is determined not by the model but by the distance of the measurement point.
- In the rows with n=200, p99 rests on only two samples; for p99 the 1,000-call row and the combined row should be used.
- The tail comes from the network: in the slowest requests the service time was still 12–20 ms (example: in the request that took 4,258 ms in `eval-dev-short` the service time was 12.2 ms).
- Success: 0 errors in all of the rows above. The faulty period is described separately below.

## Connection reuse

| Case | n | p50 | min | max | Description |
|---|---:|---:|---:|---:|---|
| New connection on every request (`bench-cold`) | 12 | 534 | 514 | 650 | Connection setup (DNS + TCP + TLS) p50 353 ms |
| First request in a sequential run | 3 runs | – | 599 | 629 | Connection setup 404–440 ms |
| Warm keep-alive (`bench-latency-h2-long`) | 999 | 187 | 182 | 741 | Reuse rate 0.999 |

A cold request took about 2.9 times as long as a warm request (534 ms and 187 ms). The client uses a single tuned `http.Transport`; an idle connection is kept for 240 seconds (the server keeps it for 300 seconds).

No meaningful difference between HTTP/2 and HTTP/1.1 was seen in this measurement: sequential p50 185 ms and 180 ms, 31.2 and 33.7 requests per second at concurrency 8. The default was left as HTTP/2; it can be changed with `celeris.TransportConfig.DisableHTTP2`.

## Concurrency and requests per second

60 calls at every level, a single client; the client-side rate bucket was set for this measurement to allow a burst of 240 calls (below the per-minute share).

| Concurrency | HTTP/2 duration (s) | HTTP/2 requests/s | HTTP/2 p50 / p95 / p99 (ms) | HTTP/1.1 duration (s) | HTTP/1.1 requests/s | HTTP/1.1 p50 / p95 / p99 (ms) | 429 |
|---:|---:|---:|---|---:|---:|---|---:|
| 1 | 12.96 | 4.6 | 184 / 271 / 532 | 12.93 | 4.6 | 179 / 265 / 867 | 0 |
| 2 | 6.49 | 9.2 | 183 / 261 / 448 | 6.66 | 9.0 | 178 / 323 / 703 | 0 |
| 4 | 3.47 | 17.3 | 183 / 263 / 562 | 3.35 | 17.9 | 183 / 346 / 363 | 0 |
| 8 | 1.92 | 31.2 | 184 / 262 / 601 | 1.78 | 33.7 | 182 / 400 / 482 | 0 |

- Throughput increased close to linearly with concurrency; latency did not degrade at 8 concurrent calls. A higher level was **not tried**; the aim was not to stress the API.
- In sustained operation the client bucket is binding: the evaluation runs (347 calls, concurrency 4, burst of 60 + refill of 9 per second) took 32.2 seconds, that is 10.7–10.8 requests per second. This is the design value corresponding to 40% (600/min) of the documented limit of 1,500 requests/min.
- Guard and ledger overhead (total time around the call minus HTTP time): p50 10.9 ms and p95 15.2 ms over 1,000 sequential calls; p50 12.3 ms and p95 50.6 ms over 240 calls with mixed concurrency 1–8. The overhead comes from the ledger write, which is synced to disk twice on every call.

## Rate limit

A real 429 was not observed; it was verified only by contract test (`TestRateLimitHonorsRetryAfter`, `TestPersistentRateLimitReturnsTypedError`). The API was deliberately not stressed; the heaviest usage in one minute was kept below half of the documented limit.

## Timeout, circuit breaker and error paths

| Event | Record | Observed |
|---|---|---|
| Network loss period | `incident-dev-standard-first-try` | 97 of 164 samples were scored. At a 5-second deadline 14 attempts timed out; 10 records completed on the second attempt, and 2 records hit the breaker after two timeouts. Consecutive errors opened the circuit breaker and a total of 67 jobs were rejected with `circuit_open` (65 of them without ever reaching the provider). The timeouts were written to the ledger at the worst-case amount (0.000211224 USD). |
| Same period, without the breaker opening | `eval-dev-short` | 164/164 successful, but p95 3,205 ms and p99 4,253 ms |
| Deliberate 1 ms deadline | `eval-errors`, `induced-timeout-decision` | `unavailable`, a single attempt, returned within 10.1 ms, an unreconciled record in the ledger |
| Invalid key, decision model | `eval-errors`, `invalid-key-decision` | `unauthorized`, a single attempt, 529 ms |
| Same client after a 401 | `eval-errors`, `halted-after-401-decision` | `unauthorized` without a network call, 0.05 ms, attempt count 0 |
| Invalid key, draft model | `eval-errors`, `invalid-key-draft` | `unauthorized`, a single attempt, 180 ms |

During the lossy period the network path was also measured by opening 60 TCP connections to the API host (this is not an API call; a one-off measurement outside `results.json`): min 162 ms, p50 173 ms, p90 249 ms, max 986 ms; 3 connections took more than 400 ms. Together with the unchanged service time, this shows that the tail comes from the network path. Later evaluations were run with a 15-second deadline and an additional pass for transient errors; none of them needed the additional pass.

## Token consumption and cost

Cost is calculated from the usage fields returned by the API and the dated price table. The "100 thousand" and "1 million" columns are multiples of the measured per-request average.

### Decision model (input 0.004 USD / million tokens, output free)

| Prompt | Number of questions | n | Average input tokens | Per request | 100,000 requests | 1,000,000 requests |
|---|---:|---:|---:|---:|---:|---:|
| short | 1 | 347 | 217.4 | 0.000000869 USD | 0.0869 USD | 0.869 USD |
| standard | 1 | 347 | 249.4 | 0.000000997 USD | 0.0997 USD | 0.997 USD |
| detailed | 1 | 347 | 406.4 | 0.000001625 USD | 0.1625 USD | 1.625 USD |
| standard | 3 | 347 | 409.4 | 0.000001637 USD | 0.1637 USD | 1.637 USD |

Calculation for the example volume in the specification (not a measurement; measured average × volume): 507 calls per minute makes 21,902,400 calls in 30 days. About 21.84 USD with the standard prompt, about 35.59 USD with the detailed prompt and about 19.03 USD with the short prompt.

### Draft model (input 0.20, cached input 0.02, output 0.70 USD / million tokens)

| Run group | n (billed) | Successful | Latency p50 / p95 / max (ms) | Service p50 (ms) | Avg. input | Avg. cached | Avg. output | Per request | 100,000 requests | 1,000,000 requests |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| test, standard prompt, 4 repetitions | 44 | 40 | 437 / 797 / 840 | 220 | 835.4 | 491.6 | 456.9 | 0.000398 USD | 39.84 USD | 398.40 USD |
| test, short prompt | 11 | 10 | 353 / 934 / 934 | 180 | 615.7 | 32.0 | 411.0 | 0.000405 USD | 40.51 USD | 405.09 USD |
| dev, standard prompt | 5 | 5 | 423 / 766 / 766 | 231 | 825.2 | 134.4 | 388.4 | 0.000413 USD | 41.27 USD | 412.73 USD |
| dev, short prompt | 5 | 5 | 377 / 745 / 745 | 172 | 623.2 | 12.8 | 365.8 | 0.000378 USD | 37.84 USD | 378.40 USD |

- Most of the draft cost is output tokens (an average of 457 output × 0.70 USD/M ≈ 0.00032 USD).
- The prompt cache lowered the cost: on the same 11 samples the first run was 0.000435 USD per request and the fourth run 0.000327 USD (average cached input rose from 224 to 803 tokens). For this reason long but fixed instructions did not turn out more expensive than short instructions.
- Responses that fail schema validation are also billed and are included in the table.
- The limit on draft throughput is not the number of requests but the output token quota: with `max_tokens` 1,500 and a 40% share the client allows about 25 draft calls per minute. In the measurement 11 calls took 11.1 seconds (including bucket waiting).

## Prompt length comparison

Held-out test split, n=347; thresholds were tuned only on the dev split. The details of the quality columns are in `docs/ai-evaluation.md`.

| Prompt | Avg. input tokens | p50 (ms) | Service p50 (ms) | 1 million requests | Precision | Recall | F1 | AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| short | 217.4 | 180 | 12.2 | 0.869 USD | 0.915 | 0.956 | 0.935 | 0.973 |
| standard | 249.4 | 180 | 13.0 | 0.997 USD | 0.927 | 0.941 | 0.934 | 0.965 |
| detailed | 406.4 | 181 | 14.9 | 1.625 USD | 0.913 | 0.980 | 0.945 | 0.989 |

Prompt length did not change the end-to-end latency (p50 180–181 ms); the service time rose from 12.2 ms to 14.9 ms. Cost increased linearly with the number of tokens.

## Single question and multiple questions

| Questions per call | n | Avg. input tokens | p50 (ms) | Service p50 (ms) | 1 million requests | F1 (contradiction question) |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 347 | 249.4 | 180 | 13.0 | 0.997 USD | 0.934 |
| 3 | 347 | 409.4 | 182 | 15.3 | 1.637 USD | 0.924 |

Asking three questions in one call is cheaper than three separate calls (409 tokens instead of 3 × 249 = 748 tokens) and does not increase latency. The quality of the main question did not improve; additional questions make sense when a separate signal is wanted.

## Memoised and non-memoised decision

The local memo (`ai.NewMemoClassifier`) stores the result for the same policy, field, masked text and question set.

| Case | n | Call time p50 | Call time p95 | Cost |
|---|---:|---:|---:|---:|
| Not in the memo, goes to the provider | 60 | 193.0 ms | 278.1 ms | 0.000059584 USD (total of 60 calls) |
| In the memo | 60 | 0.002 ms | 0.004 ms | 0 |

Repeatability: when the same input was asked several times with the same prompt (164 inputs, 2,213 calls) the score difference was p50 0.01, p90 0.08, p95 0.11, max 0.23; 28 inputs received the same score every time and 4 inputs fell on both sides of the 0.5 boundary. The memo also removes this variability.

## Comparison with local rules

| Comparison | Status | Reason |
|---|---|---|
| Local rules only | NOT_RUN | The product's local rule engine has not yet been connected to this tool. The `LocalJudge` interface in `cmd/aieval` is waiting for the real engine. |
| Local rules + AI | NOT_RUN | Same reason. The combining logic (`compareLocal`) is ready and was verified in a unit test with a fake judge; no real number was produced. |

The `sim-local-provider-*` rows are a simulation of the deterministic local **test provider**; it is not the product's rule engine and does not replace this comparison.

## Not measured

- Latency from a location close to the service region: not measured.
- Concurrency above 8 and load close to the per-minute limit: not measured (deliberately).
- Natural 429, 402, 5xx behaviour: not observed.
- p99 for `celeris-1` with a sample larger than 44: not measured.
- Long-running (hourly) stability: not measured.

## Reproducing

```sh
set -a; . ./.env; set +a
go run ./cmd/aieval smoke
go run ./cmd/aieval eval --suite decision --split dev --variant standard --timeout 15s --name eval-dev-standard
go run ./cmd/aieval eval --suite decision --split test --variant standard --timeout 15s --name eval-test-standard
go run ./cmd/aieval eval --suite draft --split test --variant standard --name eval-draft-test-standard
go run ./cmd/aieval eval --suite errors --name eval-errors
go run ./cmd/aieval bench --suite latency --n 1000 --name bench-latency-h2-long
go run ./cmd/aieval bench --suite cold --n 12 --name bench-cold
go run ./cmd/aieval bench --suite concurrency --levels 1,2,4,8 --n 60 --name bench-concurrency-h2
go run ./cmd/aieval bench --suite memo --n 60 --name bench-memo
go run ./cmd/aieval report
```

Before every run the tool compares the planned worst-case cost with the remaining budget and does not start if it would exceed it. `--provider local` runs a simulation without the network.
