# Usage ledger, traffic figures and alerts

This document describes how traffic is counted, how the counts reach the control plane, how they are reconciled with the origin and with refusal records, and how alerts are raised and delivered. Nothing in this document is a measurement; measured figures live in `docs/test-results.md`.

## What is counted

Every request that reaches an agent ends in exactly one of these outcomes, and each outcome has its own counter:

| Counter | Meaning |
|---|---|
| `allowed` | accepted by the policy and passed on |
| `observed` | would have been refused, passed on because the rule is in observation mode |
| `blocked_validation` | refused because the request does not match the declared shape |
| `blocked_security` | refused by a security rule or signature |
| `blocked_policy` | refused by policy (unknown route, method, role, session rule) |
| `blocked_restriction` | refused because the sender is under a temporary restriction or rate limit |
| `unavailable` | answered with an error by the agent itself (not ready, overload, internal error) |

Three more counters describe what happened after the decision: `forwarded` (attempts to reach the origin), `origin_failed` (attempts that produced no usable answer) and `response_held` (answers replaced because response inspection refused them). `deferred_forwards` counts uploads whose forwarding happens later than the request that carried them.

Reconciliation compares `forwarded` with what the origin counted and the refusal counters with the stored refusal records; a difference is reported, never hidden.

Counters are kept per site, route and minute. Three latency histograms (total, engine, origin) are kept per site and minute with fixed bucket bounds, so histograms from several agents can be added without loss. Counters are never sampled.

The ledger never contains request content: no address, no path, no query, no header, no body. A route is named by its policy route identifier; requests that match no route are counted under `unmatched`, and when a site has more routes than one record can carry, the smallest ones are folded into `other`.

## From the agent to the ledger

* The request path only increments counters in memory. It never waits for the network, the disk or the control plane.
* Once a minute the agent closes the minute, writes the record to a bounded spool on disk (`AGENT_USAGE_SPOOL_BYTES`, default 32 MiB) and sends it. Each record carries an epoch (one per agent process start with an empty spool) and a sequence number that grows by one.
* The control plane stores a record under `(organisation, agent, epoch, sequence)`. A second delivery of the same record is acknowledged and counted once. A different record under an already used sequence number is refused with `409` and kept as a conflict for inspection; the ledger is not changed.
* A missing sequence number is an open gap. An open gap is visible in the summary, in `/usage/gaps` and as an alert; it closes when the late record arrives. A range with an open gap is never reported as matching.
* When the control plane is unreachable the agent keeps protecting traffic, keeps counting and retries (`AGENT_USAGE_RETRY`, default 5s). If the spool is full or a record is older than the spool keeps, records are dropped; the agent counts dropped minutes and bytes (`GET /internal/v1/usage`, `waf_usage_*` metrics) and the control plane sees the missing sequence numbers as an open gap, so a loss is never silent.
* A new epoch (agent restarted without its spool) is recorded as an epoch change, because records of the previous epoch may be lost.
* A clean stop writes the open minute to the spool first. A hard stop (kill, out of memory, power loss) loses the counts of the open minute; at its next start the agent skips one sequence number, so the ledger shows a gap that never closes and the affected range is never reported as complete. The agent counts such starts (`unclean_starts`).
* When an agent is enrolled again under another identity, whatever the old identity had not had acknowledged is discarded and counted (`forgotten_minutes`, `events_forgotten`) and a new record series starts at 1. A count is never attributed to an identity it was not gathered under. The agent switches its counters at the moment the control link loads the new identity, so requests served under the new identity are kept.

Each organisation has its own intake budget (`CONTROL_USAGE_REQUESTS_PER_MINUTE`, default 6000, and `CONTROL_USAGE_IN_FLIGHT`, default 8). An organisation that floods the intake is answered with `429` and a retry delay; other organisations keep their share. `CONTROL_USAGE_STORED_ROWS` bounds the rows an organisation may hold.

## Refusal and observation records

Besides counters, the agent offers a record for every refusal and every observation: route, action, reason code, rule identifier, policy version, origin of the decision, status code, a correlation identifier and the time. No request content is included. The queue is bounded (`AGENT_EVENT_QUEUE`, default 4096 entries, `AGENT_EVENT_MAX_AGE`, default 10 minutes); when it overflows, records are dropped and the number of dropped records is counted in the minute record as `dropped_events`. Counters are not affected by a full queue.

Records of allowed requests are not sent by default. `AGENT_EVENT_ALLOWED_PER_MILLION` enables a sampled share for debugging; the sampled share never feeds any total.

A member can open one record with `GET /api/v1/orgs/{org}/events/{id}` and mark it as a wrong refusal with `POST /api/v1/orgs/{org}/events/{id}/dispute`. A dispute changes no decision by itself; it is evidence for a person who edits the policy, and it raises the informational alert `refusal_disputed`.

## Reading the figures

| Endpoint | Content |
|---|---|
| `GET /api/v1/orgs/{org}/usage/summary` | totals of a period, record count, open gaps, completeness |
| `GET /api/v1/orgs/{org}/usage/routes` | totals per route |
| `GET /api/v1/orgs/{org}/usage/gaps` | open and closed gaps, epoch changes, conflicts |
| `POST /api/v1/orgs/{org}/usage/reconcile` | verdict for one site and time range |
| `GET` / `PUT /api/v1/orgs/{org}/usage/retention` | retention in days |
| `GET /api/v1/orgs/{org}/traffic/summary`, `/series`, `/reasons`, `/latency` | figures for the panel |
| `GET /api/v1/orgs/{org}/analytics/breakdown`, `/series`, `/refusals/{table}` | breakdowns, comparison series and refusal tables of the Analytics screen, see [analytics.md](analytics.md) |

Totals of the last minutes are provisional until every agent has delivered them; the response says whether the period is complete.

Hourly rollups (`usage_site_hours`, `usage_route_hours`) are kept next to the minute rows by database triggers on every insert, update and delete of a minute row, so they always equal the sum of their minutes. A query whose range starts and ends on a full hour and asks for no minute step reads the rollups instead of the minute rows; the answer is the same, it only reads sixty times fewer rows.

### Reconciliation

`/usage/reconcile` compares, for one site and a closed time range:

1. the ledger totals,
2. the stored refusal and observation records of the same range,
3. optionally the number of requests the origin counted (`origin.requests` in the request body, supplied by the caller).

The verdict is `match`, `explained`, `mismatch` or `incomplete`. `incomplete` names its causes: `range_open` (the range ends too close to now, see `CONTROL_USAGE_SETTLE`, default 3 minutes), `open_gap` (an open gap lies in the range), `epoch_change`, `usage_conflict`, `events_dropped` or `events_outside_retention`. `explained` means the totals differ and a recorded cause accounts for the difference (for example failed origin attempts). `mismatch` lists each difference with both numbers. The service never turns an incomplete range into a match.

## Retention and deletion

Default retention is 7 days for refusal records, 90 days for minute rows and 400 days for daily summaries; an organisation may shorten or extend them within fixed bounds. When minute rows age out they are folded into daily summaries first, so long-range totals stay available without the detailed rows.

The hourly rollups follow their source rows: when minute rows are folded or removed, the matching hours are reduced by the same amounts and removed when nothing is left; when refusal records expire, the hourly refusal rollups lose the same counts. Deleting a site removes all of its rollups.

Deleting an organisation removes its ledger rows, alert rules, alerts, webhook endpoints, delivery log and refusal disputes in the same transaction. Agents of a deleted organisation can no longer deliver records.

## Alerts

Alert rules exist per organisation with safe defaults; each rule has a kind, a severity, thresholds, a cool-down and the number of consecutive clean evaluations that resolve it.

| Kind | Raised when |
|---|---|
| `agent_silent` | an enrolled agent has not reported for the configured minutes |
| `agent_certificate` | an agent certificate is close to expiry |
| `traffic_surge` | recent traffic of a site exceeds its own baseline by the configured factor |
| `refusal_series` | security refusals of a site in the window reach the threshold |
| `usage_gap` | a minute record is missing for longer than the allowed delay |
| `usage_conflict` | a record contradicted an already stored one |
| `usage_storage_full` | the organisation's ledger is close to its row bound |
| `usage_epoch_change` | an agent started a new record series |
| `events_dropped` | an agent dropped refusal records because its queue was full |
| `spend_cap` | background review spending reached a share of the monthly cap |
| `task_backlog` | commands for an agent have been waiting too long |
| `restriction_stuck` | a restriction at an external firewall could not be lifted or applied |
| `refusal_disputed` | members marked refusals as wrong |
| `task_ownerless` | a firewall task has no agent to execute it |
| `response_withheld` | a response was withheld by response inspection |

One cause produces one alert. While the cause lasts, new evidence is merged into the open alert; inside the cool-down no further notice is sent. When the cause is gone for the configured number of evaluations the alert is resolved and exactly one recovery notice is sent. A cause that returns after a recovery is a new alert. A muted alert sends nothing until the mute ends; muting needs the right to change organisation settings.

### Notices

Notices go to the panel, to the local mail queue for owners, administrators and analysts, and to the endpoints of the organisation: signed webhooks, Slack channels and Microsoft Teams channels. Each rule chooses its channels (`in_app`, `webhook`, `slack`, `teams`, `email`); new default rules use all of them. On upgrade, only default rules that were never edited and use every earlier channel (`in_app`, `webhook` and `email`) gain `slack` and `teams`, with a new revision and no member named as the editor; custom rules and every edited default rule keep their channels, and their owners add Slack or Teams to them in the rule editor.

A webhook request is an HTTPS `POST` with a JSON body and these headers:

| Header | Content |
|---|---|
| `X-Waf-Timestamp` | Unix time of the attempt |
| `X-Waf-Signature` | `v1=` followed by the hex HMAC-SHA256 of `timestamp + "." + body` with the endpoint secret |
| `Idempotency-Key` | the same value for every attempt of one notice |

The receiver should verify the signature, refuse timestamps older than a few minutes and treat a repeated `Idempotency-Key` as already handled. The secret is shown once when the endpoint is created or rotated; afterwards only its version is visible. The endpoint address and the secret are stored sealed; lists show the host and a masked path.

A notice never contains request content, client addresses, member names, mail addresses or credentials. It carries the alert identifier, kind, severity, state, site and agent identifiers, counts and a link into the panel.

Delivery is bounded: 5 seconds per attempt, up to 5 attempts with growing pauses, at most one request at a time per receiver host and two per organisation, and a bounded queue per endpoint. A slow or failing receiver delays only its own notices. An answer that arrives after the attempt's time limit counts as a timeout and the notice is sent again with the same `Idempotency-Key`, so a receiver that answers only because the connection was closed is never recorded as a delivery. Responses are read up to a small bound and never stored. Redirects are not followed.

Receivers must be public HTTPS addresses. Addresses that resolve to loopback, private, link-local or metadata ranges are refused at creation and again at delivery time, so a receiver cannot be used to reach the internal network. `CONTROL_ALERT_WEBHOOK_ALLOW` (comma separated `host:port` pairs, empty by default) lets an operator allow named internal receivers; the development stack uses it for its local receiver simulator, which is not part of an installation.

### Slack and Microsoft Teams

An endpoint has a kind: `webhook` (default), `slack` or `teams`. Add one in the panel under Alerts → Webhooks by choosing the channel and pasting the address the provider gave you, or with `POST /api/v1/orgs/{org}/alert-webhooks` and `{"url": "…", "kind": "slack"}`.

| Kind | Address | Message |
|---|---|---|
| `slack` | an incoming webhook of a Slack app, `https://hooks.slack.com/services/…` | `text` plus Block Kit `blocks`: a header with the title of the alert kind, fields for organisation, severity, notice, kind, site, agent, counts, codes, times and alert identifier, and buttons to the alert list and the delivery log |
| `teams` | a Teams workflow (Power Automate, `https://….logic.azure.com/workflows/…` or `https://….environment.api.powerplatform.com/…`); connector-based incoming webhooks (`….webhook.office.com`) were retired by Microsoft in May 2026 and are refused (https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook) | a `message` with one Adaptive Card 1.4: the title, a fact set with the same fields and `Action.OpenUrl` actions to the alert list and the delivery log |

The content is the content of the webhook notice; the organisation name is added because a chat channel has no other way to tell organisations apart. Text from the organisation is escaped: `&`, `<` and `>` for Slack, so a name can never become a mention or a link; the Markdown characters of Adaptive Cards with a backslash for Teams. Links point at the panel address `CONTROL_LINK_URL`; without it the messages carry no links.

The address of a chat endpoint is its secret. It is stored encrypted like the webhook address, lists and the delivery log show only `https://host/***`, and the address must be `https` on port 443 at a host of the chosen provider (`hooks.slack.com` with a `/services/` path; a subdomain of `webhook.office.com`, `logic.azure.com` or `environment.api.powerplatform.com`), otherwise the API answers `400 WEBHOOK_PROVIDER_MISMATCH`. The provider check is repeated before every attempt. Chat endpoints have no signing secret: no `X-Waf-*` or `Idempotency-Key` header is sent, nothing is shown at creation, and rotation answers `409 WEBHOOK_SECRET_NOT_USED`.

Slack and Teams notices use the same queue as webhooks: the same timeout, attempts, back-off, per-host and per-organisation bounds, queue bound and test rate limit, the same refusal of private addresses at connection time and no redirects. The delivery log records them under the channel `slack` or `teams` and can be filtered by it; the test action sends a sample that says it is a test. The host allow-list `CONTROL_ALERT_WEBHOOK_ALLOW` also lifts the provider check for its `host:port` pairs; the development stack uses that for the receiver simulator, which answers on `/chat/slack/…` and `/chat/teams/…` like the providers do. Tests never send anything to Slack or Teams.

Evaluation runs every `CONTROL_ALERT_INTERVAL` (default one minute) and the delivery queue is polled every `CONTROL_ALERT_POLL` (default 5 seconds). Several control plane replicas may run; evaluation and delivery use leases in the database so a notice is sent once.

## Limits of this stage

* Traffic that never reaches an agent is not counted.
* The origin count used in reconciliation is supplied by the caller; the product does not read origin logs.
* Mail is written to the local mail queue; connecting a mail service is an installation task.
* Signals are evaluated from minute records and therefore lag real time by at least the delivery interval plus `CONTROL_SIGNAL_LAG` (default 2 minutes).
