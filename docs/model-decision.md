# Model decision mode

By default the model never takes part in the decision of a request: the agent decides with its local rules and the model only reviews samples afterwards (`docs/ai-review.md`). The model decision mode is an opt-in exception the owner asked for (decision K-127); the agents of `make install-agent` have it on by default, see "In an installation". In this mode the agent asks the decision model, through the control plane, about a request before it forwards it, and refuses the request when the model says a value contradicts the purpose of its field.

The mode is for correctness on selected routes, not for throughput. One answer of the built-in decision model takes about 0.2 seconds and that provider accepts 1,500 calls per minute for the whole account.

The model that is asked is the one the organisation has selected and connected in the panel (`docs/ai-review.md`, "Provider connection in the panel"): the built-in decision model with the key of the installation or with the organisation's own key, or the review model of a custom OpenAI-compatible endpoint. The agent does not know which one it is and needs no setting for it; it keeps asking the control plane. The figures on this page (0.2 seconds, 1,500 calls per minute, the evaluation) describe the built-in model; for a custom endpoint the latency and the quality of the scores are those of the model behind it and are not measured by this project.

## What is asked

Only fields the policy offers for review are sent: a string parameter with `review: true` and a `purpose` text, for example the search text of a shop with the purpose "Free text product search term". The purpose is the instruction the model judges the value against. The question is always the same: does this value clearly contradict the described use of the field. The answer is a score between 0 and 1.

A value leaves the agent only masked, exactly as a background sample does: secrets, tokens, addresses, e-mail addresses and long numbers are replaced by placeholders first, then the masked text is sent in pieces of at most 512 characters that overlap by 64. A value of up to 512 characters is one call; a message of 1,000 characters is three. A request sends at most 8 pieces, shared in turn among at most `AGENT_MODEL_DECISION_MAX_FIELDS` fields in the order the policy declares them, and reads at most 16 KiB of reviewed values. Fields with sensitive names (password, token, card and similar) are never sent. Nothing is written to the review queue and no value is logged.

The policy refuses `review: true` on a field the mode could not judge: a field that takes several values, a name the provider side treats as sensitive, a name longer than 64 characters, and query or path fields of HEAD and OPTIONS routes.

### All eligible fields

With `AGENT_MODEL_DECISION_FIELDS=all` the agent offers every field it could judge, also when the policy does not mark it: every `string` parameter in the path, the query or the body that takes one value, has a name of at most 64 characters that is not sensitive and is not a query or path field of a HEAD or OPTIONS route. Headers, sensitive names and multi-value fields are never offered. A field without a purpose gets one from its route: the route description followed by "Field <name> in the <location>.", or "The <location> field <name> of <METHOD> <path>." when the route has no description. This happens in memory after the signature of the bundle was checked, at start and for every bundle the control plane sends; the signed bundle is not changed.

The model adds a check on these automatic fields; the local rules stay the protection for whatever it cannot judge. Fields the policy offers itself are asked first, the automatic ones after them in policy order, within `AGENT_MODEL_DECISION_MAX_FIELDS` and the 8 pieces of a request. An automatic field that does not fit, because there are more fields than the limit, its value needs more pieces than are left or the 16 KiB are used up, is not asked and is counted as partial; the request keeps the local decision for it and is never refused with `MODEL_UNJUDGED` because of it. A field the policy offers itself keeps the strict rule below. A score at or above the threshold refuses the request whichever kind of field it came from.

## How a request is decided

1. The local rules decide first, as always. A request they refuse stays refused with its own reason.
2. When the request has at least one reviewed field, the agent sends the masked pieces to the control plane in one call and waits at most `AGENT_MODEL_DECISION_TIMEOUT_MS`. This happens before an upload is held or sanitised.
3. The control plane checks the organisation's settings (traffic review on, provider, a usable connection, consent, monthly cap), reserves the cost, takes one call from the organisation's calls per minute for every piece and asks the model once per piece, through the organisation's own connection when one is set in the panel.
4. When the highest score reaches `AGENT_MODEL_DECISION_THRESHOLD`, the request is refused with status 403, origin `security`, reason `MODEL_CONTRADICTION` and rule `model-decision-v1`. The origin is not reached.
5. When the values of fields the policy offers itself could not all be judged in full, the request is refused in the same way with reason `MODEL_UNJUDGED`: a value needs more pieces than are left, the request has more reviewed fields than the limit or more reviewed text than 16 KiB, a field arrives more than once, or the control plane could not judge a piece. When this is known beforehand the agent refuses without asking the model. Otherwise a client could hide a value from the model by making it long.

When the model cannot answer, for any reason that does not lie in the request, the local decision stands: the request is served as if the mode were off, and the case is counted.

- The control plane never lets a request wait for a free call: without one the answer is `rate_limited` at once. An organisation has at most 32 such calls in flight.
- When the settings do not permit the call, the budget is used up or the provider is paused after an error, the control plane answers with a refusal code. The agent then asks nothing for 5 seconds and afterwards checks with a call that carries no value before it sends values again. The same check precedes the first values after a start.
- After three calls in a row that failed (control plane not reachable, time-out, provider error) the agent asks nothing for 1 second, doubling up to 30 seconds while calls keep failing; after a pause one request tries again and the others wait for its result. A scored answer ends it. A call that was only refused for the rate limit never starts a pause.

A refusal of this mode does not feed the automatic restriction counters. A route in observe mode is never refused by it; the would-be refusal is only recorded, also for values that could not be judged in full.

## Agent settings

| Variable | Default | Meaning |
|---|---|---|
| `AGENT_MODEL_DECISION` | `off` | `observe` asks and records, `enforce` also refuses. Needs an agent that is enrolled with a control plane |
| `AGENT_MODEL_DECISION_THRESHOLD` | `0.80` | Score from which a request is refused, 0.50 to 0.99 |
| `AGENT_MODEL_DECISION_SCOPE` | `allowed` | `allowed` asks only for requests the local rules let through; `all` also asks for refused requests and records the answer |
| `AGENT_MODEL_DECISION_TIMEOUT_MS` | `3000` | Longest wait of one request for the model, 100 to 10000 |
| `AGENT_MODEL_DECISION_MAX_FIELDS` | `8` | Reviewed fields asked per request, 1 to 8, offered fields first, then automatic ones, each in policy order; a request with more offered fields is refused in enforce mode, automatic fields beyond the limit are skipped |
| `AGENT_MODEL_DECISION_CONCURRENCY` | `32` | Requests that may wait for the model at once, 1 to 256; further requests are not judged |
| `AGENT_MODEL_DECISION_FIELDS` | `offered` | `offered` asks only the fields the policy offers; `all` also offers every eligible field the policy does not mark, see "All eligible fields" |
| `AGENT_MODEL_DECISION_LOG` | unset | File that receives one JSON line per judged request, without values. Lines are written in the background; when the writer falls behind, lines are dropped and counted |

An invalid value stops the agent at start. The organisation's side is set in the panel under AI settings or with `PUT /api/v1/orgs/{org}/ai/settings`: traffic review on, the provider, the consent and the monthly cap, `limits.calls_per_minute` and `limits.timeout_seconds` close to the agent's wait. The key, and for a custom endpoint the address and the model name, are set in the same place under "Provider connection"; with nothing set there the key file of the installation is used as before. On the control plane `CONTROL_AI_RATE_SHARE` (default `0.4`) is the share of the provider's limit this installation may use; `limits.calls_per_minute` of an organisation cannot exceed what the installation lets through steadily (540 at the default, 1,350 with the whole limit).

## In an installation

Unlike a hand-started agent, the agents of `make install-agent` (`docs/installation.md`) run this mode by default: `MODEL_DECISION` is `enforce`, `MODEL_DECISION_THRESHOLD` is `0.80` and `MODEL_DECISION_FIELDS` is `all`, so every eligible string parameter is judged against a purpose taken from its route. The command passes them as `AGENT_MODEL_DECISION`, `AGENT_MODEL_DECISION_THRESHOLD` and `AGENT_MODEL_DECISION_FIELDS`, stores a different choice in the settings file and keeps it on later runs; the other agent settings keep their defaults. The check starts as soon as the organisation has a connected provider with traffic review on under AI settings; before that the control plane refuses the call and the local decision stands. To look at the answers first, run `MODEL_DECISION=observe make install-agent` and switch back with `MODEL_DECISION=enforce make install-agent`; `MODEL_DECISION_FIELDS=offered` limits the check to parameters the policy offers for review, and `MODEL_DECISION=off` stops it.

## What is recorded

- The decision record of the agent (`GET /internal/v1/decisions/{id}` on the admin port) carries `model_decision` with the mode, the scope, `asked` (pieces sent, which is the number of model calls), `fields` (fields asked), `partial` with `partial_reason` and `partial_field`, `masked` (fields with a masked part), the state (`scored`, `unjudged`, `unavailable`, `refused`, `busy`, `paused`), the highest score, its field, the threshold and the wait.
- `GET /internal/v1/model-decision` on the admin port shows the settings and counters; `/metrics` has `waf_model_decision_requests_total`, `waf_model_decision_fields_total`, `waf_model_decision_samples_total`, `waf_model_decision_unavailable_total`, `waf_model_decision_gate_checks_total`, `waf_model_decision_pauses_total` and `waf_model_decision_wait_seconds`.
- Refusals appear in the event list of the panel with reason `MODEL_CONTRADICTION` or `MODEL_UNJUDGED`.
- Spending counts towards the monthly cap of the organisation and the installation ledger.

## Limits

- The score is not a calibrated probability. In fields that carry code or free text the labelled evaluation found it unreliable (`docs/ai-evaluation.md`); use the mode on narrow fields and look at observe results before enforcing.
- The model does not see what the masker hides. Text placed where a secret would be, for example after `password=` or inside a key block, reaches the model as a placeholder; the local rules still read the whole value. The record counts such fields in `masked`.
- Eight pieces cover about 3,600 characters of reviewed text per request after masking, for example one value of 2,048 characters and three short ones. In enforce mode a request with more is refused as `MODEL_UNJUDGED`, so set `max_length` on the reviewed fields of a route to fit, and watch observe mode first: a route whose reviewed fields can never be judged, for example because of its length limits, refuses every request.
- The custom decision API (`/v1/decisions`) answers with the local decision only.
- Each judged request costs one more call to the control plane and about 0.2 seconds, and one model call per piece.
- Every request to a judged route spends model calls. Someone who floods such a route uses up the calls per minute, or the monthly cap, of the organisation; during that time requests are not judged and only the local rules protect the route. The mode adds a check, it does not replace the rules, and a rate limit on the route keeps the calls for real visitors.
- A policy with a reviewed field that takes several values, has a name the provider side treats as sensitive or a name longer than 64 characters, or a reviewed query or path field on a HEAD or OPTIONS route is refused by this version, also by an agent that loads an already signed policy. Change such a policy before the upgrade.
- The control plane lets 90 percent of its share of the provider's limit through steadily and keeps the rest for bursts, so the sustained rate of an installation with the whole limit is 1,350 calls per minute. The organisations of one installation share that rate: while one of them uses it up, the requests of the others are answered on the local decision. The agent tells the control plane how long it still waits, and a call that could not be sent in that time is not sent at all.
- A fault of the provider or of the connection to it never refuses requests: an answer the control plane cannot read, an unexpected status or three unreadable values in a row count as the model not being available, and the local decision stands. This holds for a custom endpoint as well: an answer that is not exactly the requested score object, a refused address, a rejected key or an unknown model name is a fault, never a score, and the agent sees it as the model not being available.
- A custom endpoint is paced by the organisation's `limits.calls_per_minute` only; no provider figure is known for it. Its circuit breaker and its pause after errors belong to that organisation's connection and do not affect other organisations. The installation ceiling `CONTROL_AI_MONTHLY_CAP_USD` bounds only calls made with the key file of the installation.

## Measuring it

`sh scripts/modelrun.sh` sends the labelled set of the project (`benchmarks/quality/templates.json`, check split) through the lab agent of the development stack with the mode on and writes `reports/modelrun/<run>/manifest.json` and `samples.jsonl.gz`. With `MODELRUN_PROVIDER=local` the deterministic local provider answers and nothing leaves the machine; this is what the stage 11 check runs. Without it the run needs `CELERIS_API_KEY` in `.env`, installs the key for the control plane of the run only, stops the provider simulator so the provider name resolves to the real service, and returns the stack to the simulator afterwards. `MODELRUN_RATE` is the number of requests per minute (default 1,380), `MODELRUN_LIMIT` shortens the run and `MODELRUN_CAP` is the organisation's cap in USD (default 2.00). Requests that got no score on the first attempt are sent once more at the end. `python3 tools/qa/dashboard.py` draws the result.
