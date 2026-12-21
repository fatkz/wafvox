# Decision API

The agent offers a private decision service for servers and applications that do not use its engine in-process. The full contract is in `api/decision-v1.yaml`. This document describes the operating rules and operational details. The management endpoints are in `docs/management-api.md`, the ready-made adapter in `docs/adapter.md`.

## Access

| Topic | Value |
|---|---|
| Listener | `AGENT_API_LISTEN`, default `:8445`, private network only, no host port is published |
| Transport | TLS 1.3, mutual TLS |
| Identity | Common name of the client certificate. The organisation and environment come from the agent's verified policy scope; they are not taken from the request body or a header |
| Decision permission | Names in the `AGENT_API_DECIDERS` list: `/v1/decide`, `/v1/check-response`, `/v1/outcomes` |
| Management permission | Names in the `AGENT_API_MANAGERS` list: `/v1/actions/{id}`, `/v1/actions/{id}/revoke` |
| Quota | `AGENT_API_RATE` requests per second per identity (default 5000). A per-identity limit with `AGENT_API_QUOTAS=name=rate` |
| Body limit | 64 KiB. A request over the limit receives 413 |

A call without a certificate receives 401; an identity that is not on an allowed list receives 403. The identity check is done before the path, so a caller without an identity cannot learn which paths exist. The test stack uses the identities `tester-decider`, `tester-manager`, `tester-limited` and `tester-stranger`, which is on no list. These names are added only by `deploy/compose/test.yml`.

## POST /v1/decide

The adapter parses the request once and sends these fields: `request_id`, `host`, `method`, `path`, the `query` pairs with their order and repetitions preserved, `client` and `coverage`.

| `coverage` | Meaning | Result on a route with body inspection |
|---|---|---|
| `no_body` | The request carries no body | If a body is required, `BODY_REQUIRED`, 400 |
| `complete_json` | The whole of a small JSON object is in the `body` field | Fields are inspected against the route definition and the CRS rules |
| `incomplete` | There is a body but the adapter could not provide all of it | `BODY_INCOMPLETE`, 400. The mandatory inspection is not considered passed |

Form bodies and files are not carried by this contract. The adapter reports them as `incomplete`, and on a route with a body definition the request is rejected.

The response is always HTTP 200 and a decision. HTTP 200 is not permission to access; the adapter applies the `action` field.

| `action` | What the adapter does |
|---|---|
| `allow` | Forwards the request to the application once |
| `block` | Responds with `client_status` (400, 403, 413 or 415) and does not forward to the application |
| `rate_limit` | Returns 429 and `Retry-After: retry_after_seconds`. Produced when the rate limit declared on the matched route is exceeded; the route definition is described in `docs/policy-language.md` |

On a route in observation mode `action` is always `allow`, the rule's suggestion is in the `would_action` field and `client_status` is not sent. Observation produces no enforcement.

`path` may hold at most 2048 characters. The limit counts characters, not bytes, so a path with multi-byte characters is accepted up to the same length as a single-byte one. Query names (128), query values (2048) and the revoke `reason` (250) are counted the same way.

### Background review state

Every decision carries `model_state`, the state of the background review for this one request. The model is never asked before the answer is sent and never changes a decision; the field only tells the caller whether a masked view of the request was handed to the review queue.

| `model_state` | Meaning |
|---|---|
| `disabled` | Background review is off for the site: the organisation has not switched it on, or the agent has no link to the control plane |
| `not_selected` | Review is on, and this request was not sampled: it fell outside the sampling share, was stopped by a security rule or an active restriction, matched no route, offered no field the policy releases for review, or the agent's sample queue or per-minute budget was exhausted |
| `queued` | Review is on and a sample of this request was accepted into the agent's queue |

Requests decided through this service are offered to the same sampler as requests that pass through the agent's own listeners, under the same consent, the same masking and the same per-minute and queue limits (`docs/ai-review.md`). The agent's decision record for inline traffic (`GET /internal/v1/decisions/{id}` on the management listener) reports the same field. A replayed decision returns the state of the first answer and is not sampled a second time. `queued` says that the sample entered the queue; a sample can still be dropped later, for example when it expires before it could be sent.

The decision goes through the same code as the in-process engine: the service converts the incoming fields into a raw request and calls the same `Decide` function. That both paths choose the same action, reason and rule for the same input is tested with twenty-five samples.

### Replay and conflict

- Within the same scope the same `request_id` with the same content receives the same decision byte for byte within 120 seconds. The record is shared between agents; whichever agent the replay reaches, the same `decision_id` is returned.
- If the same `request_id` arrives with different content, 409 `REQUEST_ID_CONFLICT` is returned. The content comparison covers the method, the path, the ordered query pairs, the client, the coverage and the body.
- A replayed decision is not authority to run the application operation again. The adapter may repeat the decision call; it does not repeat the request that goes to the application.

## POST /v1/check-response

Checks the small JSON response, not yet sent, of an allowed request. `parent_decision_id` must be an `allow` decision issued in the same scope with the same `request_id`, and the policy version must not have changed. Otherwise 409 is returned. An unknown decision receives 404.

If the route definition has a `response.fields` list, every field in the response must be on that list. A single field that is not on the list produces `hold` and the adapter does not send the body. The decision response does not carry the field name or its value. On a route without a response definition the result is `forward` and `RESPONSE_NOT_INSPECTED`.

## POST /v1/outcomes

The adapter reports the action it applied. The service writes the record to the durable queue and returns 202 after confirming that it has been committed to disk.

- The security severity, the rule family and the decision time are not taken from the client; they are read from the decision record on the server.
- `applied` must agree with the recorded decision. A call that reports `block` for an allow decision, or `allow` or a different status code for a reject decision, receives 409 `OUTCOME_MISMATCH`.
- If the same `event_id` arrives a second time, 202 and `duplicate` are returned. The same content arriving with a different `event_id` for the same decision is also counted as `duplicate`; no second record is written to the queue. Different content with the same ID receives 409.
- The application's own 403 response is recorded separately with the class `application_denied`, the agent's rejection with the class `waf_block`.
- The decision record is kept for 15 minutes. A report that arrives after that receives 404.

## Errors

The error body carries the `trace_id`, `code` and `retryable` fields. Responses with `retryable: true` also include a `Retry-After` header. API errors are not security rejections and are not written to client counters.

| Status | Example code | Meaning |
|---|---|---|
| 400 | `JSON_INVALID`, `REQUEST_INVALID`, `QUERY_INVALID`, `CLIENT_INVALID`, `BODY_INVALID` | Request outside the contract. Duplicate keys, undefined fields and trailing data are rejected |
| 401 | `SERVICE_IDENTITY_REQUIRED` | No client certificate |
| 403 | `PERMISSION_DENIED` | The identity has no permission for this operation |
| 404 | `SITE_UNKNOWN`, `DECISION_UNKNOWN`, `ACTION_UNKNOWN`, `NOT_FOUND` | No record |
| 405 | `METHOD_NOT_ALLOWED` | The path exists but the method is not the one the contract defines. The `Allow` header names the accepted method. This status is an addition; `api/decision-v1.yaml` does not list it |
| 409 | `REQUEST_ID_CONFLICT`, `DECISION_MISMATCH`, `POLICY_VERSION_CHANGED`, `EVENT_CONFLICT` | ID conflict or binding mismatch |
| 413 | `BODY_TOO_LARGE` | The 64 KiB limit was exceeded |
| 429 | `QUOTA_EXCEEDED` | The identity's quota is exhausted, can be retried |
| 503 | `STORE_UNAVAILABLE`, `POLICY_UNAVAILABLE`, `QUEUE_FULL` | No state store or policy, can be retried |

When the state store cannot be reached the service produces no decision and returns 503, because the replay guarantee cannot be given. The agent's own data path does not depend on this store and keeps working.

## GET /v1/actions/{id}

Reads one action in the caller's scope: an action of a provider connector, or a `provider: local` action kept by the decision service itself. An action of another organisation or environment answers 404 `ACTION_UNKNOWN`.

- `confirmed` always carries `checked_at` and a `verification_level` of `membership_checked` or `enforcement_checked`; `failed` always carries `error_code`.
- For a provider action `expired` is set only after the removal at the provider has been verified.
- A `local` action applies nothing at any provider. When its time has passed it is reported as `expired` with `verification_level: none`, and `checked_at` is not set by the expiry, because nothing was checked.

## Limits of this version

- `client.subject_ref` is checked for its form and is part of the replay comparison, but has no other effect: restrictions and counters use `session_ref` and the client address.
- Form bodies, files and request headers are not carried by this contract, so a request decided here can be sampled for review only on its path, query and JSON body fields; uploaded files are never part of such a sample.
- `model_state: queued` is fixed when the decision is made. Later loss of the sample (expiry, a refused delivery, review switched off) is not reported back through this API.
- A `local` action that is revoked is reported as `revoked` with `verification_level: removal_checked` once the decision service has settled the revocation in its own store; no provider is involved.
- Over this API the automated tests read provider actions through a stand-in for the action queue (`cmd/agent`); the stack tests read `local` actions and check the refusal for another organisation's action.
- The 405 answer is not listed in `api/decision-v1.yaml`.

## State store

| Key | Content | Lifetime |
|---|---|---|
| `waf:{organisation/environment}:req:<request_id>` | Content digest and decision | 120 s |
| `waf:{organisation/environment}:dec:<decision_id>` | Trusted decision record | 15 min |
| `waf:{organisation/environment}:evt:<event_id>`, `out:<decision_id>` | Outcome deduplication | 15 min |
| `waf:{organisation/environment}:outcomes` | Outcome queue (stream), at most 1,000,000 records, 503 when full | 15 min, trimmed on every accepted delivery |

An outcome can only be accepted while its decision record exists, so nothing about a decision outlives that record. Sizing: a decided request with one outcome holds about 1.45 KB for 15 minutes (queue entry about 600 bytes, two deduplication records of 192 bytes, decision record 464 bytes; sizes sampled in the development store), which is about 1.3 MB of store memory per request per second on this path. The `maxmemory 256mb` of `deploy/valkey/valkey.conf` covers roughly 150 requests per second sustained through the decision service; raise it for more. The store refuses writes when it is full (`noeviction`), because evicting restrictions would be worse; the decision service then answers `503 STORE_UNAVAILABLE` and the failure policy of the route applies. The agent's own data path writes nothing per allowed request.

Writes are atomic in a single script. A write to the outcome queue waits with `WAITAOF` until it has been committed to disk. If `AGENT_REDIS_ADDR` is empty the agent uses an in-memory store. This mode is for single-agent development; records are lost on restart and are not shared between agents.

## Metrics

The `/metrics` output on the agent's management endpoint contains the `waf_api_requests_total{operation,status}` and `waf_api_replays_total` counters.
