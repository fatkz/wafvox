# Celeris integration

This document records the provider contract that the `internal/ai/celeris` package relies on. Every item was read from the official documentation (docs.celeris.ai), and where possible it was also tested with a real API call.

- Documentation check date: 2026-12-18
- Real API verification date: 2026-12-18 (local time, UTC+3)
- Pages read: llms.txt, authentication, models, making-requests, decisions, errors, rate-limits, pricing, security, going-to-production, measuring-latency, prompting, known-issues, api-reference, quickstart, agentic-workloads
- Hosts accessed: only `docs.celeris.ai` (documentation) and `inference.celeris.ai` (API)

Status column: **docs** was read from the documentation only, **docs + real call** was additionally verified with a live response, **not verifiable** could not be found in the permitted sources.

## Authentication

| Topic | Verified information | Status |
|---|---|---|
| Scheme | `Authorization: Bearer ck_...`, required on every request | docs + real call |
| Key format | Starts with `ck_`; bound to a workspace, there is no separate rate limit per key | docs |
| Invalid key | `401`, `error.code = invalid_api_key`, not retried | docs + real call |
| If the key check cannot complete | `503 authentication_unavailable`; it does not mean the key is invalid, retried with backoff | docs |
| New key | Creation, rotation and revocation usually take effect within one minute | docs |
| Limits | 5 private keys per member, 5 shared keys per workspace | docs |

The client carries the key only inside `ai.Secret`. The key is not written to the URL, the body, the trace ID, an error text or the log; even if the provider response echoes the key back, it is removed from the error detail (contract test: `TestAPIKeyNeverLeaks`).

## Endpoints

| Job | Model name (`model` field) | Method and full URL | Status |
|---|---|---|---|
| Rule draft | `celeris-1` | `POST https://inference.celeris.ai/celeris-1/v1/chat/completions` | docs + real call |
| Suspicious field review | `celeris-1.1-decision` | `POST https://inference.celeris.ai/celeris-1-decision/v1/systemone` | docs + real call |

- The warning in the specification was confirmed: for the decision model the URL path segment is `celeris-1-decision` and the model name in the body is `celeris-1.1-decision`. If the path and the `model` field do not agree the provider returns a validation error; if the path is unknown it returns `404`.
- The decision model offers two formats: Jev-compatible `POST /v1/systemone` (`state` + named `questions`) and OpenAI Decisions-compatible `POST /v1/decisions` (`input` + ordered `questions`, `predicate` type, `probability` field). Because the specification asks for the `systemone` format and the documentation confirms it, the client uses `systemone`. The two endpoints share the same price and rate limit.
- The decision model does not offer the chat or Responses endpoints, and there is no streaming.
- A regional endpoint is documented only for `celeris-1`: `https://us-east-1.aws.inference.celeris.ai/celeris-1/v1`. The client uses only the global host; the host is fixed in the code, no URL is taken from the panel or from user input, and redirects are not followed.

## Request and response schemas

### celeris-1, structured output

Request fields (docs + real call):

```json
{
  "model": "celeris-1",
  "messages": [
    {"role": "system", "content": "<fixed instructions>"},
    {"role": "user", "content": "{\"method\":\"GET\",\"path\":\"/search\",\"description\":\"...\"}"}
  ],
  "response_format": {"type": "json_schema", "json_schema": {"name": "endpoint_policy_draft", "schema": {}}},
  "max_tokens": 1500
}
```

Fields used in the response: `model`, `choices[0].message.content` (JSON text), `choices[0].finish_reason`, `usage.prompt_tokens`, `usage.completion_tokens`, `usage.prompt_tokens_details.cached_tokens`.

Behaviours verified from the documentation:

- For `celeris-1`, JSON mode works only on a non-streaming `/chat/completions` request. The schema counts as input tokens.
- `finish_reason = length` indicates that the output may be incomplete; the client treats this as an invalid response.
- If the schema cannot be satisfied, `400 response_format could not be satisfied` is returned; this response carries `usage` and is billed. The client writes this usage to the ledger.
- `temperature`, `top_p` and `seed` are accepted but `celeris-1` ignores them; the same request can produce different output.
- The reported output usage can exceed the requested `max_tokens` value; accounting is done with the `usage` in the response. For this reason the reservation assumes `2 × max_tokens + 256` tokens for the output.
- If `max_tokens` is not given, 2,048 is assumed. The context window is 131,072 tokens (prompt + requested output).

Observed in the real call: the `model` field came back as `celeris-1`, `finish_reason` was `stop`, the content was JSON conforming to the schema, and `usage` carried all three fields. The `Server-Timing: processing;dur=...` header arrived on every successful response.

### celeris-1.1-decision, System One

Request fields (docs + real call):

```json
{
  "model": "celeris-1.1-decision",
  "state": {"endpoint": {}, "field": {}, "value": "<masked field text>"},
  "questions": {
    "contradicts_field_use": {"type": "noul", "instructions": "...", "criteria": {"true": "...", "false": "..."}}
  }
}
```

Response (docs + real call):

```json
{
  "model": "celeris-1.1-decision",
  "answers": {"contradicts_field_use": {"type": "noul", "noul": 0.95}},
  "usage": {"input_tokens": 122, "output_tokens": 0}
}
```

- `state` can be a string or any JSON value. Questions are sent by name and the response comes back with the same names.
- Question types: `noul` (probability of yes, 0–1), `choice`, `score`. The client uses only `noul`. For `noul`, `criteria` is optional and has the form `{"true": ..., "false": ...}`.
- Probabilities are rounded to two decimals.
- At most 512 questions in one request (64 if an explanation is requested), a body of at most 8 MiB, at most 100,000 JSON values.
- `x_celeris.explain` is optional and slows the request down; the client does not use it.
- On every response the client verifies the following: `model` is the expected name, every requested question is present in the response and there are no extras, `type = noul`, and `noul` is a JSON number in the range 0–1. Otherwise `ErrInvalidResponse` is returned and the review job is counted as failed.

## Usage fields and price

The prices were read from https://docs.celeris.ai/pricing on 2026-12-18 and are kept as a dated setting in `internal/ai/celeris/settings.json`. There is no price constant in the code.

| Model | Input (USD / million tokens) | Cached input | Output | Usage fields |
|---|---:|---:|---:|---|
| `celeris-1` | 0.20 | 0.02 | 0.70 | `prompt_tokens`, `completion_tokens`, `prompt_tokens_details.cached_tokens` |
| `celeris-1.1-decision` | 0.004 | 0.004 | free | `input_tokens`, `output_tokens` |

- `cached_tokens` is a subset of the `prompt_tokens` value; uncached input is `prompt_tokens - cached_tokens`.
- For the decision model, `input_tokens` covers not only the submitted `state` and questions but everything the model reads; it must be read from the response.
- The documentation says that input usage can be larger than the submitted prompt (input processed more than once is counted each time). For this reason the reservation assumes tokens equal to twice the body bytes plus a fixed share.
- Requests that continue to be processed after the connection is dropped can be billed. A call that times out is written to the ledger at the worst-case amount as "unreconciled".
- `429` responses are not billed. For the decision model a `502` response carries no `usage` and is not billed.
- Credit is prepaid; when the balance reaches zero all keys receive `402`.

Because a decision call stays below one micro USD (the measured average is about 1 micro USD), cost is kept as an integer number of **nano USD**. `ai.Usage.CostNanoUSD` is the exact value, and `CostMicroUSD()` gives the same value in micro USD.

## Rate limits

Defaults read from https://docs.celeris.ai/rate-limits on 2026-12-18:

| Model | Requests / min | Input tokens / min | Output tokens / min |
|---|---:|---:|---:|
| `celeris-1` | 300 | 2,000,000 | 120,000 |
| `celeris-1.1-decision` | 1,500 | 10,000,000 | 600,000 |

- Limits are per workspace and per model and are shared across all keys. The traffic of one model does not affect the limit of the other.
- According to the documentation the limits are applied approximately; in short bursts a `429` can be received below the limit as well.
- By default the client uses 40% of the documented per-minute limit (`Config.RateShare`), and it also applies a concurrency cap and token-per-minute buckets.

## Error cases

| Status | `error.code` | Client behaviour | Status |
|---|---|---|---|
| 400 | validation code | `ErrBadRequest`, not retried; if `usage` is present it is written to the ledger | docs |
| 401 | `invalid_api_key` | `ErrUnauthorized`, not retried, the guard of the affected model halts (`Guard.Halted`) | docs + real call |
| 402 | `insufficient_quota` | `ErrPaymentRequired`, not retried, spending stops | docs |
| 404 | none | `ErrBadRequest` | docs |
| 408 | `request_timeout` | `ErrUnavailable`, retried with backoff | docs |
| 413 | `payload_too_large` | `ErrBadRequest` | docs |
| 422 | none (`detail` array) | `ErrBadRequest`; on a malformed body `systemone` returns `detail` instead of the error envelope | docs |
| 429 | `rate_limit_exceeded` or `service_busy` | `ErrRateLimited{RetryAfter}`; `Retry-After` is the base wait in seconds | docs |
| 502 | `upstream_error` | `ErrUnavailable`, retried with backoff | docs |
| 503 | `service_unavailable`, `authentication_unavailable` | `ErrUnavailable`, retried with backoff | docs |
| network error, timeout | none | `ErrUnavailable`, bounded retry, circuit breaker | real call |

- Some `5xx` responses may carry no JSON body; the client looks only at the status.
- A real `429`, `402` or `5xx` was not observed in this work; these paths were verified only by contract test.

## Headers

| Header | Direction | Meaning |
|---|---|---|
| `X-Client-Trace-Id` | request | Random trace ID generated by the client; echoed in the response |
| `X-Request-Id` | response | Request ID for support; `ai.Usage.RequestID` |
| `Server-Timing: processing;dur=...` | response | Service time from receipt of the request to the response headers (ms); `ai.Usage.ServerProcessing` |
| `Retry-After` | response | Seconds, for `429` |

The server keeps an idle connection open for 300 seconds. The client transport keeps an idle connection for 240 seconds; this way the client closes the connection before the server does.

## Data handling and retention

Verified on https://docs.celeris.ai/security:

- The request body is processed in order to produce the response.
- Request metadata (model, region, result) and billing records (token counts, credit consumed) are retained.
- **Samples** of prompts and responses are retained in order to investigate problems and improve the models. A sample is retained after detected personal information has been removed. This can be turned off in the Console; in organisations with several members, administrators and owners can turn it off for the whole organisation.
- Keys are encrypted at rest.

Difference from the specification:

- The specification says that the privacy notice gives a default content retention period of 90 days. The official documentation pages that were read **do not state** a retention period. The privacy notice (`celeris.ai/privacy`) was not read because it is outside the hosts permitted in this work. The 90-day figure is **not verifiable**.
- Whether sample retention is turned off cannot be queried through the API. The product should show this as a user declaration and should not give a zero-retention guarantee.
- The conclusion does not change: no content goes out until the organisation explicitly permits it; outgoing content is limited to the fields on the allowlist, masked and restricted in length.

## Differences between the specification and the documentation

| Topic | Specification | Official documentation (2026-12-18) | Implemented |
|---|---|---|---|
| Decision endpoint | only `systemone` | `systemone` and `decisions` | `systemone` |
| Decision model cached input price | not stated | 0.004 USD / million | added to the settings |
| `celeris-1` rate limit | not stated | 300 requests/min, 120,000 output tokens/min | added to the settings; the output token bucket is the binding limit |
| Error cases | 401, 402, 429, 5xx | additionally 408, 413, 422 and `503 authentication_unavailable` | all mapped |
| `systemone` validation error | not stated | `422`, no error envelope, `detail` array | `ErrBadRequest` |
| Retention period | 90 days | no period stated, sampling and an opt-out exist | marked as not verifiable |
| Cost unit | not stated | a decision call is ~1 micro USD | integer nano USD |

## Links to show in the product

- Console: https://console.celeris.ai/
- Billing: https://console.celeris.ai/settings/billing
- First setup: https://docs.celeris.ai/quickstart
- Privacy: https://celeris.ai/privacy

The user adds a payment method in their own account, activates the workspace, loads credit and obtains a private key from the API keys screen. The product makes no purchases and does no automatic balance top-up.

## Updating the settings

When a price or a rate limit changes, the values in `internal/ai/celeris/settings.json` and the `checked_at` date are updated together. A versioned settings file can also be loaded from outside with `celeris.ParseSettings` (`Config.Settings`). Prices are kept as decimal text and converted to nano USD without floating-point error.

## Observed in real calls (2026-12-18)

The items below were read from the real API records under `benchmarks/runs/`.

| Observation | Evidence |
|---|---|
| Both models responded with a single `CELERIS_API_KEY` | `smoke`: 2 decision calls, 1 draft call, all successful |
| `X-Request-Id` arrived on every response | `bench-latency-h2-long`: 1,000 of 1,000 calls; `eval-draft-test-standard-r2`: 11 of 11 calls |
| `Server-Timing` arrived on every successful response | service time p50 13.3 ms on decision calls (n=3,924) |
| The decision model returned `usage.output_tokens` as 0 | total output 0 tokens across 4,215 reconciled calls |
| Input tokens on a decision call are between 217 and 410 depending on prompt length | short prompt 217, standard 249, detailed 406, three questions 409 (average) |
| The `celeris-1` prompt cache works | 224 cached tokens per call on the first run, 803 on average on the fourth run |
| Input usage can be larger than the submitted prompt | `eval-draft-test-standard-r3`, `draft-11`: similar calls were 779 tokens while this call reported 1,558 `prompt_tokens` |
| An invalid key returned `401` and was not retried | `eval-errors`: `invalid-key-decision`, `invalid-key-draft` |
| `json_schema` output conformed to the schema syntactically but could carry a semantic contradiction | `diag-draft-contradiction-repeat`: `min_number > max_number` in 5 of 6 calls; server validation rejected it |
| Natural `429`, `402`, `5xx` | not observed |
