# AI review and privacy

The product can ask a model for a second opinion about selected field values. This document describes what the feature does, what it never does, what leaves the installation, and how an organisation turns it on. Architecture background is in [AI architecture](ai-architecture.md); the provider contract is in [Celeris integration](celeris-integration.md); offline evaluation is in [AI evaluation](ai-evaluation.md).

## What it is and what it is not

- The model is never on the request path. A request is decided by the local policy and the local security rules before any sample exists. A model answer cannot stop, delay or change a request, and a finished review never changes how the same request is decided later.
- A model answer is advice for people. It cannot write a rule, publish a policy version, change a user's rights or call a firewall connector. The only thing an approved recommendation does is edit the policy draft, through the same draft editor a person uses; publishing stays a separate, audited step.
- A score is the model's answer to one question about one value. It is not an attack probability and it is not a calibrated confidence. Thresholds are configuration and should be checked against labelled samples with `aieval` before anyone relies on them.
- When the model is switched off, unreachable, rate limited or out of budget, protection continues unchanged; only the background review stops.

## First-install state

| Setting | Value after installation |
|---|---|
| Provider | `local` (a deterministic provider inside the control plane) |
| External calls | off |
| Privacy confirmation | not given |
| Draft assistance consent | off |
| Traffic review consent | off |
| Monthly cap of the organisation | 0 |
| Sampling | off |
| Installation ceiling `CONTROL_AI_MONTHLY_CAP_USD` | 0 |
| Provider key (`CELERIS_API_KEY` in `.env`) | empty |
| Provider connection set in the panel | none |
| `CONTROL_AI_ENDPOINT_ALLOW` | empty |
| `CONTROL_AI_PANEL_CONNECTIONS` | empty (connections set in the panel are allowed) |

With these values the number of outbound calls is zero, agents sample nothing, and nothing is stored for review. The panel and all local rules work without a provider key.

## Two separate uses, two separate consents

| Use | Who triggers it | Consent | Model |
|---|---|---|---|
| Draft assistance | a person editing a policy | `draft_assist` | drafting model |
| Traffic review | the background sampler | `traffic_review` | decision model |

One consent never enables the other. Either use works with the `local` provider at no cost and with no outbound call.

## Provider connection in the panel

The connection to an external model is set on the AI page of the panel, in the section "Provider connection" (`/app/ai`). Nobody has to edit a file on the server for it. An organisation can hold one connection of each kind:

| Kind | Provider value | Address | Models | Key |
|---|---|---|---|---|
| Built-in service | `celeris` | fixed, `https://inference.celeris.ai` | fixed: `celeris-1.1-decision` for review and decisions, `celeris-1` for drafts | the organisation's own key |
| OpenAI-compatible endpoint | `openai_compatible` | any `https` base address, for example `https://models.example.com/v1` | one model name for review and decisions, one for drafts (empty: the same) | optional; a model hosted without authentication needs none |

Rules that hold for both kinds:

- Only an owner or an admin can store, change or remove a connection, only with a session (a management key is refused with `SESSION_REQUIRED`) and only after an authentication within the last 10 minutes (`REAUTH_REQUIRED` otherwise; the panel asks for the password again). A role that can read the AI settings sees the state read-only.
- The key is write-only. No API returns it, it is not written to a log and it is not part of an audit entry. The panel and `GET /api/v1/orgs/{org}/ai/connections` show only whether a key is stored, when it was last changed and by whom. A key can be replaced (`PUT .../ai/connections/{kind}` with `api_key`) and removed (`DELETE .../ai/connections/{kind}/key`); the whole connection is removed with `DELETE .../ai/connections/{kind}`.
- The key is stored encrypted in the database (`waf.ai_connections.sealed_key`): AES-256-GCM with a random nonce, the same sealing the product uses for second-step secrets, under a key that is derived from the installation secret `mfa.key` in the secrets volume and bound to the organisation and the kind. A sealed value copied to another organisation, another kind or another installation cannot be opened; the connection then answers `PROVIDER_KEY_UNREADABLE` until the key is entered again. A backup of the database alone does not contain a usable key; a restore needs the secrets volume of the same installation.
- After a provider rejected a key, the health state of the organisation keeps a fingerprint of the connection so that the halt ends when the connection changes (`waf.ai_health.key_id`). The fingerprint is an HMAC under the same installation secret, bound to the organisation and the kind, also for the key file of the installation. Without the secrets volume it cannot be used to test guesses of a key against a database backup. No API returns it.
- The address is not a secret. It is shown to every role that can read the AI settings and it is written to the audit entry. Never put a token of a gateway into its path; a credential belongs in the key field.
- Every accepted change writes an audit entry (`ai.connection_update`, `ai.connection_delete`) with the kind, the address, the model names, the prices and what happened to the key (`replaced`, `kept`, `removed`, `none`), never the key.
- A change takes effect with the next call, on every control plane replica: each stored connection has an identity that is never used again, so a connection that was removed and stored again is never served by a client built for the removed one. A halt after a rejected key is lifted when the connection is changed, so a corrected key is tried at once.

### Forbidding connections set in the panel

The operator of an installation can forbid this route: `CONTROL_AI_PANEL_CONNECTIONS=off`, read at start. Then no organisation can store an address or a key in the panel (every change is refused with `PANEL_CONNECTIONS_FORBIDDEN`, status 403), the page says so instead of offering the forms, and connections stored before the setting was changed are ignored without being deleted: only the installation key file can reach a provider. Empty or `on` allows panel connections; any other value stops the start, and the start log names the state. An organisation cannot lift the setting.

### Scope, precedence and fallback

A connection belongs to one organisation, like the provider choice, the consents, the monthly cap and the health state. It is stored under row-level security, the sealed key is bound to the organisation, and the client built from it (with its own connections, its own circuit breaker and its own halt state) is used for that organisation only. One organisation's key or address is never used for another.

| Selected provider | Connection of the organisation in the panel | What is used |
|---|---|---|
| `celeris` | key stored | the organisation's key |
| `celeris` | none | the key file of the installation (`CELERIS_API_KEY`, `CELERIS_KEY_FILE`); without one the provider cannot be selected (`PROVIDER_KEY_MISSING`) |
| `openai_compatible` | endpoint stored | that endpoint |
| `openai_compatible` | none | nothing; the provider cannot be selected and no call is made (`PROVIDER_CONNECTION_MISSING`) |

When nothing is set in the panel, an installation behaves exactly as before: the key file of the installation, the fixed address and the fixed models.

### Limits that apply to a connection

| Limit | Installation key file | Connection set in the panel |
|---|---|---|
| Monthly cap of the organisation | applies | applies; a cap of 0 stops every call, also to an endpoint without prices |
| Installation ceiling `CONTROL_AI_MONTHLY_CAP_USD` and its ledger | applies | does not apply: the spending is on the organisation's own account at its provider, not on the operator's key |
| `limits.calls_per_minute`, `limits.timeout_seconds`, at most 32 decision calls in flight | apply per organisation | apply per organisation, with the same upper bound for `calls_per_minute` |
| Share of the provider's published rate (`CONTROL_AI_RATE_SHARE`) | shared by every organisation that uses the installation key | built-in service: the same share, counted for the organisation's own key; custom endpoint: no provider figure is known, only the organisation's limits apply, with at most 8 calls at a time and 256 waiting |
| Circuit breaker and pause after errors | one for the installation key | one per connection; a failing endpoint of one organisation never pauses another |

Cost of a custom endpoint is computed from the token usage the endpoint reports and the two prices stored with the connection (USD per million input and output tokens, 0 by default). With a price above 0 an answer without usage is refused as `invalid_response`, because the call could not be booked. With both prices 0 a call books nothing but still reserves the smallest amount before it is sent, so the cap keeps working as a switch.

### Addresses a custom endpoint may use

The control plane must not become a tool for reaching internal services. The address of a custom endpoint passes the same guard as an alert webhook, when it is stored and again every time a connection is opened:

- `https` only, no user name or password in the address, no query and no fragment, port 443 or 1024 and above.
- The host is resolved and refused when any of its addresses is loopback, private (including unique-local and site-local IPv6), link-local, carrier shared, reserved, multicast, unspecified or a cloud metadata address, also when written as an IPv4-mapped or translated IPv6 address. Single-label names and names under `.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa` and `.intranet` are refused without a lookup.
- The connection is opened to the address that was checked, not to a second lookup, so a name that changes its answer between the check and the connection (DNS rebinding) reaches nothing. The certificate is verified for the host name.
- A redirect is never followed; it ends the call as a provider fault. An answer is read up to 1 MiB. A call ends at the time limit of its use: `limits.timeout_seconds` of the organisation for a review, the agent's wait for a decision, 30 seconds for a draft.
- A refusal about the form of the address names what is wrong (`scheme`, `userinfo`, `syntax`, `port`, code `ENDPOINT_URL_INVALID`). Every other refusal answers the same class `forbidden` (code `ENDPOINT_TARGET_FORBIDDEN`), whether the name does not exist, is an internal name or resolves to an internal address, so the answer cannot be used to map names inside the operator's network. The exact class (`private`, `loopback`, `metadata`, `unresolved` and so on) is written to the log of the control plane with the organisation and the host, without the path and without the key.

A model inside the operator's own network needs an exception set by the operator of the installation: `CONTROL_AI_ENDPOINT_ALLOW` lists exact `host:port` entries, comma separated, that may be private. It is empty by default, there is no other way around the guard, and it is read at start. An entry only lifts the address rules for that host and port; `https`, certificate verification and everything else stay as they are, so the endpoint needs a certificate the control plane trusts (`SSL_CERT_FILE` adds a private root).

The allow list belongs to the installation, not to an organisation. On an installation shared by several organisations every organisation's owner or admin can point a custom endpoint at an allow-listed `host:port`, with any path below it and with a key of its own choice, and the control plane will send `POST` requests there. List only endpoints that every organisation of the installation may reach and that authenticate their callers themselves; on a shared installation with organisations that do not trust each other, leave the list empty.

A public address needs no exception: an owner or admin can make the control plane send a `POST` to any public `https` host on port 443 or 1024 and above, and the provider test reports the outcome and the latency. This is the same reach an alert webhook has.

### What a custom endpoint receives

The built-in service is called as described in [Celeris integration](celeris-integration.md). A custom endpoint is called with `POST <address>/chat/completions` in the OpenAI chat completions format, with `Authorization: Bearer <key>` when a key is stored:

- `model`: the stored model name; `messages`: one `system` message with fixed instructions and one `user` message that is a JSON document; `response_format`: a named `json_schema`; `max_tokens`.
- For a review or a decision the JSON document holds exactly what the built-in service receives: `state.endpoint` (method, route template and the outline text with the deterministic verdict and the names, types and sizes of the declared parameters), `state.field` (name, location, type, purpose), `state.value` (the masked excerpt) and the question. The answer must be the JSON object `{"scores": {"<question>": <number from 0 to 1>}}` with exactly the questions asked.
- For draft assistance the JSON document holds the method, the path and the masked description; the answer must match the policy draft schema.
- Field text is only ever in the `user` message, never in the instructions.

An answer that is not exactly the requested object (prose, a fenced block, a number as text, a value outside 0 to 1, a missing or unasked question, a cut-off answer, a tool call, more than one choice) is a provider fault with class `invalid_response`. Nothing is derived from it and it is never retried as if it were a score.

The masking, the offered fields and everything under "What can leave the installation" are the same for every provider. What changes is the receiver: with a custom endpoint the organisation chooses who gets the masked excerpts, and the acknowledgement and the privacy declaration are asked again when the organisation switches from one external provider to another.

### Provider test

"Provider test" on the same page sends one built-in synthetic sample through the connection the organisation has selected and names the outcome:

| Outcome | Meaning |
|---|---|
| `ok` | reached, and the answer was a valid score |
| `address_refused` | the address is, or now resolves to, a refused address |
| `unauthorized` | the provider rejected the key (401 or 403) |
| `payment_required` | the provider reports no credit (402) |
| `model_not_found` | the provider does not know the model name |
| `invalid_response` | the answer was not a score in the expected form |
| `unavailable` | not reachable, no answer in time, or a server error |
| `rate_limited`, `bad_request`, `budget` | the provider limits the rate, refused the request, or the monthly cap leaves no room |

The answer carries no key, no address and no text of the provider.

## Turning on the external provider

Only an owner or an admin can change these settings, and every accepted change is written to the audit log.

1. A connection exists. Either the organisation stores one in the panel (see above), or, in the stack started from `docker-compose.yml`, the operator of the installation puts the key of the built-in service into `.env` as `CELERIS_API_KEY`, runs the setup step again and sets a ceiling above zero in `CONTROL_AI_MONTHLY_CAP_USD`. An installation started with `make install` has only the panel route; see [installation.md](installation.md). Like every other secret of the installation, that key is never passed to a service through its environment: `setup generate` writes it to a file that only the control plane can read (`celeris_api_key` in its secrets directory), and removes that file when the variable is empty. Agents, the worker and the panel never receive a provider key, whichever way it was set. The address of the built-in service is fixed in code.
2. In the organisation's settings, `external_calls` is switched on together with the acknowledgement text `external-calls-accepted` in the same request.
3. `privacy_confirmed` is switched on. This is a statement by the organisation that it checked the retention setting in the provider console (Settings → Privacy) and accepted the provider's data processing terms. The product cannot verify that setting through the provider API, so it is stored and shown as self-declared, with who confirmed it and when. The provider's privacy notice describes a default content retention of 90 days; this product does not promise that the provider keeps nothing.
   The declaration is given for one receiver. A request that selects `celeris` or `openai_compatible` must carry `privacy_confirmed: true` itself, also when a declaration is already stored and also after a step through `local`; it is stamped again with who and when. The stored declaration is withdrawn (`privacy_confirmed` becomes false, audit entry `ai.settings_update` with cause `receiver_changed`) when the receiver of the selected provider changes: the host or port of the custom endpoint's address changes, the selected connection is removed or stored again, or the selected built-in service moves between the organisation's own key and the key file of the installation in either direction. No call goes out until an owner or admin makes the declaration again (`PRIVACY_CONFIRMATION_REQUIRED`); the panel shows a warning next to the checkbox. Replacing a key, a model name, a price or the path on the same host keeps the declaration.
4. A monthly cap above zero is set for the organisation.
5. The provider is switched to `celeris` or to `openai_compatible`.

Each missing step refuses the change with its own code: `PROVIDER_KEY_MISSING`, `PROVIDER_CONNECTION_MISSING`, `EXTERNAL_CALLS_REQUIRED`, `ACKNOWLEDGEMENT_REQUIRED`, `PRIVACY_CONFIRMATION_REQUIRED`, `MONTHLY_CAP_REQUIRED`. Any of the switches can be turned off again at any time; the conditions are checked again before every call.

The panel offers steps 2 to 5 as one. While a stored connection is not in use, the block "Start using …" under the connections asks for the monthly cap and for both consents, and sends a single settings request: it selects that provider, allows external calls, turns on help with policy drafts and the review of sampled values, and, when sampling was off, sets a default sampling of 10,000 random and 1,000,000 uncertain values per million, 30 samples per minute and a queue of 256. It then runs the provider test and shows its outcome. Neither consent can be skipped, and every setting stays editable in the card below.

Account preparation at the provider is done by the customer in the customer's own account: [console](https://console.celeris.ai/), [billing](https://console.celeris.ai/settings/billing), [first setup](https://docs.celeris.ai/quickstart), [privacy](https://celeris.ai/privacy). The product never buys credit and never tops up a balance.

## What can leave the installation

Only a bounded view of a sampled request, and only for fields the policy offers:

- A parameter is offered with `"review": true` in the policy. Only a `string` parameter in the path, query or body that has a `purpose` and a name that is not sensitive can be offered. Headers can never be offered. The OpenAPI import never offers a field; a person has to.
- An agent started with `AGENT_MODEL_DECISION_FIELDS=all` offers, in memory and without changing the signed policy, every parameter that could carry `"review": true`, with a purpose derived from its route when the policy has none (`docs/model-decision.md`). Background samples and the model decision mode then see those fields too. Headers, sensitive names and multi-value fields are never offered this way either.
- From a sampled request the agent sends: the method, the route template, the names, types and sizes of the declared parameters, the deterministic verdict and reason, and a masked excerpt of at most 512 characters of the one field under review.
- An uploaded file is described by the extension of its name, the declared media type, the type derived from its first 32 bytes and its size. No file bytes leave the agent, and the sampler does not read a file beyond those 32 bytes.
- The excerpt is masked on the agent and again on the control plane before it is stored or sent: credentials, tokens, cookies, e-mail addresses and long digit runs are replaced by placeholders.
- Never sent and never stored for review: passwords, keys, cookies, session identifiers, client addresses, authorization headers, header values, files, values of parameters that are not offered, the host name of the site.

Field text is treated as untrusted data everywhere: it is placed in the `state` of the request to the model, never in the instructions, and every model answer is validated against a fixed schema before use.

## Sampling

Sampling is decided by the control plane and delivered to the agents of the organisation; an agent without a control plane link never samples.

| Setting | Meaning |
|---|---|
| `random_per_million` | share of allowed requests that are sampled |
| `uncertain_per_million` | share of uncertain events that are sampled: a validation refusal, or a request that observe mode let through although the policy would have refused it |
| `per_minute` | upper bound of samples per agent per minute, independent of traffic |
| `queue` | upper bound of samples waiting on the agent |

Both paths of an agent feed the same sampler: requests that pass through its own listeners and requests decided through the decision API for a server adapter (`docs/decision-api.md`). The same settings, masking and limits apply to both, and each decision reports the outcome as `model_state`: `disabled` while sampling is off, `not_selected` when the request was not sampled, `queued` when a sample was accepted. A decision API request carries no headers, form body or file, so only its path, query and JSON body fields can be reviewed. Security blocks and requests stopped by an active restriction are never sampled. On the control plane the intake has its own per-minute and queue limits for the organisation, and the review worker has a per-minute call limit, a timeout, bounded retries and a circuit breaker. Samples older than fifteen minutes are dropped as expired instead of being sent late. Finished samples are deleted after 7 days, the same period as masked events.

## Spending

- Cost is computed from the token usage the provider returns and the dated prices in `internal/ai/celeris/settings.json`. A review by the `local` provider and every test against the simulator in the development stack cost nothing and are not booked as spending.
- The organisation's monthly cap is enforced atomically, including work that is still queued: an amount is reserved before a call, replaced by the real cost afterwards and released on failure. A sample that would exceed the cap ends as `skipped_budget` without a call.
- The amount reserved for a review assumes at most one token per byte of the request plus a fixed allowance; the measured calls recorded in [AI benchmark](ai-benchmark.md) used about 0.3 tokens per byte. If the provider ever reports more than the reservation, the real cost is booked and can exceed the cap by that difference; the installation ledger reserves a wider worst case.
- A custom endpoint cannot book more than its call could have cost. The reservation of a call assumes two tokens per byte of the request plus 2048 input tokens, and twice the `max_tokens` the control plane sent plus 256 output tokens. An answer that reports more input or output tokens than that is refused as `invalid_response`; its numbers are not recorded and the reservation is kept as unreconciled spending, so one answer can never use up the monthly cap. Costs are computed without overflow: a result beyond the number range counts as the largest amount and is stopped by the cap.
- A connection set in the panel is booked against the monthly cap of its organisation only; the prices of a custom endpoint are the two figures stored with the connection.
- The installation ceiling `CONTROL_AI_MONTHLY_CAP_USD` bounds the sum over all organisations that use the key file of the installation. It is kept in a file ledger of one control plane process; an installation that runs several control plane replicas must run the review workers in one of them. Spending shown here is this product's own measurement; it is not the balance of the provider account.

## Provider failures

| Provider answer | Effect |
|---|---|
| 401, and 403 from a custom endpoint | connection shown as `unauthorized`; no further call until an owner or admin saves the settings again or changes the connection |
| address of a custom endpoint refused | the review is recorded as failed with class `address_refused`; nothing was sent and nothing is booked |
| 402 | connection shown as `payment_required`; spending stops |
| 429 | the worker waits as long as `Retry-After` asks |
| 5xx, network error, timeout | bounded retries, then the circuit breaker pauses calls |
| malformed answer, score outside 0–1, wrong model | the review is recorded as failed with class `invalid_response`; nothing is derived from it |

In every one of these states the gateway keeps deciding requests with local rules.

The review workers (`CONTROL_AI_WORKERS`) are shared by all organisations of an installation, so the queue is served fairly: among the organisations that have a sample ready, the one with the fewest reviews in progress goes first, then the one that was served longest ago, and the oldest sample first within it. An organisation whose endpoint answers slowly, up to its `limits.timeout_seconds`, keeps one worker busy while the others serve the rest; it gets more workers only while no other organisation waits. A worker never waits for an organisation's own call rate (`limits.calls_per_minute`) while it holds a sample: the sample goes back to the queue without counting as an attempt, the organisation is passed over until a call is free again, and the worker takes the next organisation's sample. Two control plane replicas that take a sample at the same instant can both pick the same organisation once; the next sample is taken fairly again.

A custom endpoint decides whatever it is asked. In the model decision mode with enforcement, an endpoint that answers every question with a high score refuses every judged request of the organisation that selected it, and one that always answers with a low score lets them all pass; in review it steers the recommendations the same way. That is inherent to delegating the judgement: select only an endpoint the organisation trusts as much as its own policy. Other organisations are not affected.

## Recommendations

Finished reviews are aggregated per route and field over a window. Two kinds exist: `rule_may_be_too_strict` (refused values that the model repeatedly sees as consistent with the field's purpose) and `field_accepts_contradicting_values` (accepted values that the model repeatedly sees as contradicting it). A recommendation shows the model name and version, the numbers behind it, up to three masked examples, the proposed draft change when one can be derived, and a feedback and approval flow. Dismissing or approving is audited; approving only edits the draft.

## Operator settings

| Variable | Default | Meaning |
|---|---|---|
| `CELERIS_API_KEY` | empty | read by `setup generate` only, which installs the key file for the control plane |
| `CELERIS_KEY_FILE` | `celeris_api_key` in the secrets directory | file the control plane reads the key from; a deployment without the setup step mounts the key there |
| `CONTROL_AI_MONTHLY_CAP_USD` | `0` | installation ceiling in USD; `0` forbids every external call |
| `CONTROL_AI_WORKERS` | `2` | number of review workers (1 to 16) |
| `CONTROL_AI_RATE_SHARE` | `0.4` | share of the provider's request limit this installation may use (greater than 0, at most 1) |
| `CONTROL_AI_LEDGER_PATH` | `/var/lib/waf-control/ai-ledger.json` | installation spending ledger; needs a writable volume and is touched only when a key file is configured |
| `CONTROL_AI_ENDPOINT_ALLOW` | empty | exact `host:port` entries, comma separated, that a custom endpoint set in the panel may use although they are private |
| `CONTROL_AI_PANEL_CONNECTIONS` | empty | `off` forbids provider connections set in the panel; empty or `on` allows them; any other value stops the start |
| `AGENT_REVIEW_POLL` | `30s` | how often an agent asks the control plane for its sampling settings |

## Development stack

The development and test stack contains a provider simulator (`aisim`) on an internal network. Inside that network the provider host name resolves to the simulator, which holds a certificate from the local test authority and a synthetic key. The control plane in that stack is given only the synthetic key; the setup step of that stack ignores the operator's key from `.env`, so it is never installed there. No test sends real request content anywhere.

The simulator also serves an OpenAI-compatible endpoint at `https://aisim/compatible/v1` with the model `sim-compatible-1` and the same synthetic key. `aisim` is a private, single-label name, so the control plane of that stack reaches it only because the test overlay sets the documented exception `CONTROL_AI_ENDPOINT_ALLOW: aisim:443`; without that line the address is refused like any other internal name.

## Protection test of a site

The page "Protection test" (`/app/test`) checks the published rules of one site with a fixed list of values; the rules need no provider. The page lists what the test needs, each with a link to the place where it is done: a verified site, a connected agent of that site and at least one published route. The provider is shown as an optional item with a link to the AI review page.

- The control plane builds the list from the routes of the active policy version and the versioned word list `internal/control/sitetest/words.json` (harmless words, Turkish text, punctuation, and detection strings of six attack families). Every route gets one request built from valid values, then values placed into its text fields, values of the wrong type, out of range, outside a list or one character too long, and three paths that no route answers. A run has at most 80 requests over at most 20 routes; routes that cannot be filled in automatically (file upload, stream, a required header, a required field with a pattern) are named on the page and left out.
- The requests are sent by the site's own agent, not by the control plane: the list travels as the agent command `protection.probe` and the agent returns one outcome per request. Only `GET` and `HEAD` requests are forwarded to the application; requests with any other method are decided by the agent and never sent on. The word list holds no destructive statement.
- Test requests are not counted in usage, rate limits or sessions, write no events and are not sampled for review.
- When the agent runs the model decision mode, every test request is also sent to the model, also those the local rules refuse, whatever scope the agent uses for live traffic. The control plane decides whether the call is made, as for live traffic (a connected provider with traffic review on), and each judged request spends model calls. A request the local rules let through is refused with `MODEL_CONTRADICTION` when the model flags it on a route in enforce mode and is marked "would block" on a route in observe mode; a request the local rules refuse stays refused. When the call is not permitted or the model cannot answer, the local decision stands. The column "Model" shows the highest score and its result (for example "0.93, would block"), or why there is none: not asked (no field to send), unavailable, not permitted, busy, paused or not judged; the counts add the requests the model flagged. These calls do not move the model counters of live traffic and are not written to the model decision log. Agents without the mode, and older agents, send no model part and the column is left out. The control plane keeps a model part only when it is well formed (a known state, a score from 0 to 1, a field of the form `query.name`); a malformed part is dropped and the outcome of the request is kept.
- One run at a time and one run per minute for a site; starting needs the right to publish policies (owner, admin, publisher), reading the result needs the right to read policies. The last 20 runs of a site are kept and removed with the site. Start and result are written to the audit trail (`site.protection_test`, `site.protection_result`).
- The result counts harmless requests let through and refused, hostile requests refused, let through, and let through only because the route is in observe mode, and requests not sent. Hostile requests that were let through are listed first with a link to their route. A run that the agent does not answer within 90 seconds ends as failed.

## What is not verified

- The provider contract is implemented from the official documentation and exercised against the simulator. The only live calls made for this repository are the small evaluation runs recorded in [AI evaluation](ai-evaluation.md).
- The OpenAI-compatible client is exercised against the simulator and test servers only. No call was made to a third-party provider or to a real self-hosted model server, so how a given server honours `response_format` is not measured; a server that ignores it and answers with prose ends as `invalid_response`.
- Scores of a model behind a custom endpoint are not evaluated by this project. The thresholds and the evaluation in [AI evaluation](ai-evaluation.md) belong to the built-in decision model.
- Masking is pattern based. Free text can contain personal data that no pattern recognises, which is why a field must be offered explicitly and why the excerpt is bounded.
- The provider's retention setting is a declaration by the organisation.
