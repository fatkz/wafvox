# Management API

Management operations are protected by a permission separate from decision operations. This document describes the management endpoints offered by the agent. Endpoint, release, key, session, event and integration management belong to the control plane and are added to this document in the relevant stages.

## Access

The endpoints are on the same listener as the decision service (`AGENT_API_LISTEN`, default `:8445`) and are open only to the certificate names in the `AGENT_API_MANAGERS` list. An adapter identity that has decision permission receives 403 from these endpoints. No credential is embedded in the browser; the panel reaches these endpoints through the control plane.

## GET /v1/actions/{id}

Returns the status of a WAF action. The response schema is the `Action` object in `api/decision-v1.yaml`.

| Status | Meaning |
|---|---|
| `pending` | The action was recorded and has not yet been sent to the provider |
| `submitted` | Sent to the provider, awaiting confirmation |
| `confirmed` | The record at the provider was read. `checked_at` and `verification_level` are required |
| `revoking` | Revocation was requested |
| `revoked` | Removal of the record was verified |
| `expired` | It was verified that the expired record no longer remains at the provider |
| `failed` | The action failed; `error_code` is required |

In this stage actions are kept in the local store and the provider is `local`. A local action applies no enforcement to traffic, so it does not move to the `confirmed` status and the `verification_level` value stays `none`. Enforcement arrives with stage 08, external providers with stage 09.

## POST /v1/actions/{id}/revoke

Requests a revocation with a reason. The body carries `operation_id` and a `reason` of at most 250 characters.

- When the request is accepted, 202 and `accepted` are returned and the action moves to the `revoking` status. Completion is followed with `GET`.
- A repeat with the same `operation_id` and the same data returns 202 and `duplicate`; the receipt ID does not change.
- If the same `operation_id` arrives with a different reason or a different action, 409 `OPERATION_CONFLICT` is returned.
- A request that arrives with a new `operation_id` for an action that is being revoked, has been revoked or has expired receives 409.
- An unknown action receives 404.

The reason, the calling identity and the time are stored together with the action record.

## Panel and management endpoints

The control service runs under `https://<panel>:8443/api/v1`. The identity is the session cookie or an `Authorization: Bearer wafk_…` management key. The account, session and role rules are in `docs/accounts.md`. The error body carries the `error`, `code` and `request_id` fields.

### OpenAPI description and interactive reference

`api/management-v1.yaml` describes every panel and management endpoint in this section as OpenAPI 3.1: method and path, path, query and header parameters, request and response bodies as JSON Schema, the error codes per status, the tags per area and the auth schemes (`session` cookie, `csrf` header for unsafe methods, `managementKey` bearer). Two extensions carry what the panel checks: `x-permission` names the permission, `x-auth` names how the caller is identified (`public`, `session`, `any-session`, `mfa-pending`, `staff`, `organization`, `organization-wide` for routes refused to environment-scoped callers, `organization-header` for `/management/v1` with `X-Waf-Organization`), and `x-session-only: true` marks routes that refuse management keys. The agent API and the decision API (`api/decision-v1.yaml`) are not part of it.

The control service serves the document read-only and without a session at `GET /api/v1/openapi.json` and `GET /api/v1/openapi.yaml` with `Cache-Control: public, max-age=300` and an `ETag`; it names no host, carries no example values and no credentials. Load it into Swagger UI, Postman or Insomnia, or generate a client from it.

The public documentation page `/docs/api` renders the same document: endpoints grouped by area with method, parameters, schemas, permission, error codes and a `curl` example. Signed in, "Try it" sends GET requests from the browser to the same origin with the member's own session; it sends no other method.

`go test ./internal/control/apidoc/` reads the route registrations from the source and fails when a registered route is missing from the document, when the document lists a route that is not registered, or when `x-auth`, `x-permission` or `x-session-only` differ from the handler wrapper. A new route therefore needs its entry in `api/management-v1.yaml`.

### Account

| Endpoint | Function |
|---|---|
| `GET /api/v1/setup` | Public, no session. `needed` is `true` while no user exists and setup is enabled, otherwise `false`. `demo` is `true` while the control plane runs with `CONTROL_DEMO=1` (sample site, self-enrolling demo agents, local demo verification) and `false` in an installation started with `make install`; the panel uses it to lead an organisation without a site to the first-run steps. `signup` is `true` only with `CONTROL_SIGNUP=open`; the panel shows registration only then. `Cache-Control: no-store` |
| `POST /api/v1/setup` | First administrator, with the single-use setup code. On success 201 `{"status": "created", "csrf_token": "…", "mfa_required": false}` and a session cookie, exactly as after sign-in. `400 EMAIL_INVALID`, `NAME_INVALID`, `ORGANIZATION_NAME_INVALID`, `PASSWORD_WEAK`, `403 SETUP_TOKEN_INVALID`, `404` once an administrator exists |
| `POST /api/v1/auth/signup`, `/auth/verify-email`, `/auth/verify-email/resend` | Sign-up and e-mail verification; sign-up exists only with `CONTROL_SIGNUP=open` |
| `POST /api/v1/auth/login`, `/auth/mfa/verify`, `/auth/logout` | Sign-in, second step, sign-out |
| `GET /api/v1/auth/session`, `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, `POST /auth/sessions/revoke-others` | Session information and revocation |
| `POST /api/v1/auth/reauth` | Re-authentication before a sensitive operation |
| `POST /api/v1/auth/password/change`, `/auth/password/forgot`, `/auth/password/reset` | Password operations |
| `POST /api/v1/auth/mfa/enroll`, `/auth/mfa/activate`, `/auth/mfa/disable` | Multi-factor sign-in |
| `DELETE /api/v1/auth/account` | Account deletion |

### Organisation, team and keys

| Endpoint | Permission |
|---|---|
| `GET`, `PATCH`, `DELETE /api/v1/orgs/{org}` | `org.read`, `org.update`, `org.delete`. The answer carries the caller's `role`, `role_name`, `custom_role_id`, `environment_id` and effective `permissions` |
| `GET /api/v1/orgs/{org}/members`, `PATCH`, `DELETE /api/v1/orgs/{org}/members/{user}` | `member.read`, `member.update`, `member.remove`. Rows carry `custom_role_id`, `custom_role_name`, `environment_id`, `environment_name` and `last_sign_in_at`. `PATCH` takes `role` (built-in) or `role_id` (custom) and/or `environment_id` (an environment, or `null` for all); `400 CHANGE_REQUIRED`, `OWNER_SCOPE_FORBIDDEN`, `ENVIRONMENT_UNKNOWN`, `403 SELF_ROLE_CHANGE`, `PERMISSION_ESCALATION`, `OWNER_REQUIRED`, `404 ROLE_UNKNOWN` |
| `POST`, `GET /api/v1/orgs/{org}/invitations`, `DELETE /api/v1/orgs/{org}/invitations/{id}` | `member.invite`. `POST` takes `email`, `role` or `role_id`, optional `environment_id`; `403 PERMISSION_ESCALATION` for a role wider than the inviter's |
| `GET /api/v1/orgs/{org}/roles` | `member.read`. Permission areas, built-in roles with their permissions, custom roles with `members` and `invitations` in use |
| `POST /api/v1/orgs/{org}/roles`, `PATCH`, `DELETE /api/v1/orgs/{org}/roles/{id}` | `member.roles`, session only. Body `name`, `description`, `permissions`. `400 ROLE_NAME_INVALID`, `DESCRIPTION_INVALID`, `PERMISSIONS_INVALID`, `CHANGE_REQUIRED`; `403 PERMISSION_ESCALATION`, `OWNER_REQUIRED`; `404 ROLE_UNKNOWN`; `409 ROLE_NAME_TAKEN`, `ROLE_BUILT_IN`, `ROLE_IN_USE` |
| `GET /api/v1/invitations/lookup`, `POST /api/v1/invitations/accept`, `POST /api/v1/invitations/register` | Invitation token |
| `POST`, `GET /api/v1/orgs/{org}/api-keys`, `DELETE /api/v1/orgs/{org}/api-keys/{id}` | `apikey.write`, `apikey.read`. The key is shown once with the `wafk_` prefix |
| `GET /api/v1/orgs/{org}/audit` | `audit.read`; refused to environment-scoped callers |

A member limited to one environment and an environment-bound key receive `403 ENVIRONMENT_SCOPE_DENIED` on organisation-wide routes (alerts, AI review settings and recommendations, project and environment creation, enrollment codes, join tokens, agent revocation); the list is in [accounts.md](accounts.md#environment-scope).

### Project, environment, site and agents

| Endpoint | Permission |
|---|---|
| `POST`, `GET /api/v1/orgs/{org}/projects` | `project.write`, `project.read` |
| `POST`, `GET /api/v1/orgs/{org}/projects/{project}/environments` | `project.write`, `project.read` |
| `POST`, `GET /api/v1/orgs/{org}/environments/{environment}/sites`, `GET /api/v1/orgs/{org}/sites/{site}` | `project.write`, `project.read` |
| `POST /api/v1/orgs/{org}/sites/{site}/verify` | `site.verify` |
| `POST /api/v1/orgs/{org}/sites/{site}/enrollment-codes` | `agent.enroll` |
| `GET /api/v1/orgs/{org}/agents`, `POST /api/v1/orgs/{org}/agents/{agent}/revoke` | `agent.read`, `agent.revoke` |
| `POST /api/v1/orgs/{org}/sites/{site}/join-tokens` | `agent.enroll`, owner or administrator session, recent sign-in. Body `label`, `expires_in_hours` (1 to 2160, required), optional `max_uses` (1 to 10000). `201` shows the token once. `409 SITE_NOT_VERIFIED`, `TOO_MANY_JOIN_TOKENS` |
| `GET /api/v1/orgs/{org}/sites/{site}/join-tokens` | `agent.read`. Use count, last use, refused attempts and state; never the token |
| `POST /api/v1/orgs/{org}/sites/{site}/join-tokens/{token}/revoke` | `agent.revoke`, owner or administrator session. Optional `reason` |

A join token lets replicas of one site enrol themselves (`AGENT_JOIN_TOKEN_FILE`), which a scaled deployment needs; the single-use enrolment code stays the way to add one agent by hand. The agent list shows for each agent whether it came from a code or from a token (`origin`) and whether it still holds a valid certificate (`inactive`). Details: [agent-enrollment.md](agent-enrollment.md).

The origin address must have the form `https://host[:port]`. A path, a query, user information, and loopback, link-local and cloud metadata addresses are rejected. During ownership verification the control service connects only to public addresses, does not follow redirects and reads at most 4 KiB.

### Events and export

| Endpoint | Permission |
|---|---|
| `GET /api/v1/orgs/{org}/events` | `event.read`. Filters: environment, site, route, action, origin, `reason` (exact reason code), client address, session and user alias, time range. `400 FILTER_INVALID` |
| `GET /api/v1/orgs/{org}/events/summary` | `event.read`. Window of 15 minutes, 1 hour or 24 hours, 5-second cache |
| `POST /api/v1/orgs/{org}/exports`, `GET /api/v1/orgs/{org}/exports/{id}` | `event.export`. CSV or line-delimited JSON, at most 31 days and 100,000 rows; the file is kept for 24 hours |
| `GET /api/v1/orgs/{org}/events/{id}` | `event.read`. One record with its dispute state |
| `GET /api/v1/orgs/{org}/events/{id}/context` | `event.read`. The record, its dispute, and what is stored around it: `site` (needs `project.read`), `agent` (`agent.read`), `policy` with the version the record names, the running version and `route_exists` (`policy.read`), `restrictions` created within 24 hours of the record for the same address, for an address seen on the listed records of the same alias, or with the record as their `event_id` (`restriction.read`), and `session` with at most 25 records before and 25 after of the same alias on the same site within 30 minutes. Sections the caller may not read are `null` or empty and are named in `withheld`. `404 EVENT_UNKNOWN` |
| `GET /api/v1/orgs/{org}/sessions/{session_ref}` | `event.read`. History of one session alias (64 hexadecimal characters, never a cookie value): first and last record, counts per action, reason code, route and site over at most the newest 100,000 records, refusals by an active restriction, operator restrictions that are in force for an address the alias used (`restriction.read`), and a page of records with `limit` up to 200 and `before`. Range `from`, `to` of at most 31 days, 7 days by default; optional `site`, `environment`. `404 SESSION_UNKNOWN`, `400 FILTER_INVALID`, `RANGE_TOO_LARGE`, `LIMIT_INVALID`, `CURSOR_INVALID` |
| `GET /api/v1/orgs/{org}/ai/comparison` | `audit.read`. For `from`, `to` (24 hours by default, at most 31 days, by receipt time) and optional `site`: reviewed samples split by local action and model verdict (`plausible`, `uncertain`, `contradicts`, `unscored`), agreement totals, `missed` and `possible_false_rejections`, samples that failed, expired, were skipped or are pending, stored cost and tokens, and the same per provider and model. At most the newest 100,000 samples are counted. `400 RANGE_INVALID`, `RANGE_TOO_LARGE`, `SITE_INVALID` |
| `GET /api/v1/orgs/{org}/ai/missed` | `audit.read`. Reviewed samples that the local decision allowed and the model scored at or above the contradiction bound, newest first, with route, field, score, times, the excerpt masked exactly as in `/ai/samples`, and the recommendation of the same field when one covers the sample (`policy.read`). `limit` up to 200, cursor `after`. `400 CURSOR_INVALID`, `LIMIT_INVALID` and the range codes above |
| `POST /api/v1/orgs/{org}/events/{id}/dispute` | `audit.read`, signed-in member only (not a key). Optional `note` of at most 500 characters. Marks a refusal as wrong once per record; it changes no decision and raises the informational alert `refusal_disputed` |
| `POST`, `GET /api/v1/orgs/{org}/support-grants`, `DELETE /api/v1/orgs/{org}/support-grants/{id}` | `support.grant` |
| `GET /api/v1/platform/organizations`, `GET /api/v1/platform/organizations/{org}/events` | Platform staff, multi-factor sign-in and a support grant. The events answer names the grant in use: `grant` with `id`, `organization_id`, `staff_user_id`, `reason`, `created_at`, `expires_at` and `remaining_seconds` |
| `GET /api/v1/platform/health` | Platform staff with multi-factor sign-in and a recent sign-in; no support grant. Installation-wide counts only, each section with `computed_at`: organisations by status, active agents, agents seen in the last 5 minutes and agents whose newest certificate ends within 14 days, applied migrations and the latest name, alert deliveries queued, sending and failed in the last hour, open usage gaps and usage minute rows of the last hour, background review (halted organisations, queued and in review) and the build version. No organisation, site or agent identity. Answers are reused for 10 seconds |

In the CSV export an apostrophe is added in front of cells that start with `=`, `+`, `-`, `@`, a tab or a carriage return.

### Usage ledger and traffic

Agents report one record per active minute with counts only. The control service stores each record once, sums them per site and minute, and answers the routes below from those sums. A key that is bound to an environment reads only that environment.

| Endpoint | Permission |
|---|---|
| `GET /api/v1/orgs/{org}/usage/summary` | `event.read`. Either `period=hour`, `day` or `month`, or `granularity=minute`, `hour` or `day` with `from` and `to` aligned to that step; at most 24 hours of minutes, 31 days of hours, 400 days of days. Optional `site` and `environment`. Totals, buckets that hold traffic, per-site totals, the three latency histograms with p50, p95 and p99, `open_gaps`, `settled`, `complete`, `minute_data_from`. `400 GRANULARITY_INVALID`, `RANGE_INVALID`, `RANGE_TOO_LARGE`, `PERIOD_INVALID`, `SITE_INVALID`, `ENVIRONMENT_INVALID` |
| `GET /api/v1/orgs/{org}/usage/routes` | `event.read`. Counts per site and route for a minute-aligned range of at most 31 days inside the minute retention, largest first; `limit` up to 500. `400 RANGE_INVALID`, `RANGE_TOO_LARGE`, `LIMIT_INVALID` |
| `GET /api/v1/orgs/{org}/usage/gaps` | `event.read`. Per agent and epoch: highest contiguous and highest sequence number, missing records, open gaps, first and last delivery; epoch changes and refused conflicting records. Filters `site`, `environment`, `agent` |
| `POST /api/v1/orgs/{org}/usage/reconcile` | `event.read`. Body `site_id`, `from`, `to` and optionally `origin.requests`. Compares the ledger with the stored refusal events and the origin figure; the verdict is `match`, `explained`, `mismatch` or `incomplete` with the differences per class and the causes that can be proven. Never `match` over an open gap or a range that has not settled; a range counts as settled once it ended `CONTROL_USAGE_SETTLE` ago (default `3m`, `1s` to `30m`). `404 SITE_UNKNOWN`, `400 RANGE_EXPIRED`, `ORIGIN_INVALID` |
| `GET /api/v1/orgs/{org}/usage/retention` | `event.read`. Configured days for events, minute records and day summaries, and the bounds |
| `PUT /api/v1/orgs/{org}/usage/retention` | `org.update`. `event_days` 1 to 90, `minute_days` 7 to 400, `summary_days` 90 to 1100 and not below `minute_days`. `400 RETENTION_INVALID` |
| `GET /api/v1/orgs/{org}/traffic/summary` | `event.read`. `from`, `to`, optional `site`, `environment`, `step`. Request counts by outcome, requests per second and total latency percentiles from the ledger; `sampling_rate` is always 1 |
| `GET /api/v1/orgs/{org}/traffic/series` | `event.read`. One point per step with allowed, blocked, would-block and unavailable counts, empty steps included; `restriction_rejected` is the part of `blocked` that an active restriction refused. Without `step` the step follows the range: minutes up to 3 hours, hours up to 8 days, days beyond; a range older than the minute records is answered in days |
| `GET /api/v1/orgs/{org}/traffic/markers` | `event.read`. Deployment markers from the audit record of policy actions for `from`, `to` (required, at most 400 days), optional `site`, `environment`, `limit` up to 500: time, kind (`publish`, `observe`, `canary`, `rollout`, `rollback`, `cancel_canary`, `cancel_observe`), version, site and actor type, newest first. No actor identity and no reason text. `400 RANGE_INVALID`, `RANGE_TOO_LARGE`, `SITE_INVALID`, `ENVIRONMENT_INVALID`, `LIMIT_INVALID` |
| `GET /api/v1/orgs/{org}/traffic/restrictions` | `event.read`. For `window` of `5m`, `15m` (default) or `1h` and optional `site`, `environment`: distinct session aliases and addresses that an active restriction refused, counted from stored events, and the number of operator restrictions in force (`restriction.read`, otherwise `null`). The control service does not store per-session restrictions; this is a count of observed refusals. `400 WINDOW_INVALID`, `FILTER_INVALID` |
| `GET /api/v1/orgs/{org}/traffic/reasons` | `event.read`. A list of refusal reason codes with counts from the stored events, largest first; `limit` up to 50, default 10 |
| `GET /api/v1/orgs/{org}/traffic/latency` | `event.read`. A list of three stages, `local_inspection`, `origin_wait` and `total`, each with p50, p95, p99 in milliseconds and the sample count for the range and per step, computed from merged histogram cells |
| `GET /api/v1/orgs/{org}/analytics/breakdown` | `event.read`. `from`, `to`, `dimension` (`route`, `site`, `outcome`), optional `site`, `environment`, `step`, `limit` (routes default 50, up to 500). Rows with requests, refusals, refusal rate, share and outcome counts (sites also latency p50/p95/p99), the events-screen filters of the row, `unlisted`, `totals` and `state`; routes up to 31 days. `format=csv` needs `event.export`. `400 DIMENSION_INVALID`, `RANGE_INVALID`, `RANGE_TOO_LARGE`, `STEP_INVALID`, `LIMIT_INVALID`, `SITE_INVALID`, `ENVIRONMENT_INVALID`, `FORMAT_INVALID`. See [analytics.md](analytics.md) |
| `GET /api/v1/orgs/{org}/analytics/series` | `event.read`. `from`, `to`, optional `site`, `environment`, `step`, `compare=true`. Points per step with outcome counts, refusals, refusal rate and latency percentiles; with `compare` the previous period of the same length and `deltas` (`current`, `previous`, `change`, `ratio`). `400 RANGE_INVALID`, `RANGE_TOO_LARGE`, `STEP_INVALID`, `COMPARE_INVALID`, `FORMAT_INVALID` |
| `GET /api/v1/orgs/{org}/analytics/refusals/{table}` | `event.read`. `table` is `reason`, `family`, `route` or `source`; `from`, `to` (up to 31 days), optional `site`, `environment`, `limit` (default 10, up to 100). Rows from the refusal records with share, refusals per decision origin, routes and rules where defined, the most frequent rule of a family, first and last time and the events-screen filters; `totals`, `rows`, `unlisted`, `truncated`, `state`; the family table also returns its rule ranges. `format=csv` needs `event.export`. `404 TABLE_UNKNOWN`, `400` codes as above |

Minute records older than `minute_days` are folded into one summary per site and UTC day and then removed; summaries are kept for `summary_days`. Deleting a site or an organisation removes its usage data. Minute records are kept for at least 7 days, the lower bound of `minute_days`, which covers a minute that an agent delivers up to 72 hours late.

### Alerts

Details: [usage-and-alerts.md](usage-and-alerts.md).

| Endpoint | Permission |
|---|---|
| `GET /api/v1/orgs/{org}/alert-rules` | `audit.read`. One rule per kind is created with safe defaults on first use |
| `POST /api/v1/orgs/{org}/alert-rules`, `PATCH`, `DELETE /api/v1/orgs/{org}/alert-rules/{id}` | `org.update`. Thresholds within the bounds of the kind, cool-down 60 seconds to 7 days, `resolve_after` 1 to 100, channels `in_app`, `webhook`, `slack`, `teams` and `email` |
| `GET /api/v1/orgs/{org}/alerts` | `audit.read`. Filters `state`, `kind`, `site`; newest first |
| `POST /api/v1/orgs/{org}/alerts/{id}/mute`, `/unmute` | `org.update`. `minutes` or `until`, optional `reason`; at most 30 days |
| `GET`, `POST /api/v1/orgs/{org}/alert-webhooks`, `PATCH`, `DELETE /api/v1/orgs/{org}/alert-webhooks/{id}` | `audit.read` to list, `org.update` to change. `kind` is `webhook` (default), `slack` or `teams`; a Slack or Teams address must belong to its provider (`400 WEBHOOK_PROVIDER_MISMATCH`). The signing secret of a webhook is shown once at creation; chat endpoints have none. Lists show `https://host/***`. `409 WEBHOOK_DUPLICATE` for an address that is already registered |
| `POST /api/v1/orgs/{org}/alert-webhooks/{id}/test`, `/secret` | `org.update`. Sends a test notice in the format of the endpoint; rotates the signing secret of a webhook and shows the new one once (`409 WEBHOOK_SECRET_NOT_USED` for Slack and Teams) |
| `GET /api/v1/orgs/{org}/alert-deliveries` | `audit.read`. Attempts, state, status class and duration per notice; no response content |

### Mail

Details: [accounts.md](accounts.md), "E-mail".

| Endpoint | Permission |
|---|---|
| `GET /api/v1/orgs/{org}/mail` | `org.update`. The organisation's mail server without its password (`password_set` instead), the last delivery and the number of waiting messages; `configured: false` when none is set |
| `PUT /api/v1/orgs/{org}/mail` | `org.update` with a panel session (`403 SESSION_REQUIRED` for an API key). `host`, `port` (25, 465, 587, 2525), `security` (`starttls`, `tls`, `none`), `username`, `password` (omitted keeps the stored one, empty removes it), `from_address`, `from_name`, `revision`. Setting a password, or keeping it while host, port, security or username change, needs a recent sign-in (`403 REAUTH_REQUIRED`). `400 MAIL_HOST_INVALID`, `MAIL_PORT_INVALID`, `MAIL_SECURITY_INVALID`, `MAIL_USERNAME_INVALID`, `MAIL_PASSWORD_INVALID`, `MAIL_FROM_INVALID`, `MAIL_ADDRESS_REFUSED`; `409 STALE_REVISION`. Answers like `GET` |
| `DELETE /api/v1/orgs/{org}/mail` | `org.update` with a panel session. Removes the server; its waiting messages return to stored. `404 MAIL_NOT_CONFIGURED` |
| `POST /api/v1/orgs/{org}/mail/test` | `org.update` with a panel session. One test message to the signed-in person's own address, at most 6 per minute per organisation (`429 TEST_RATE_LIMITED`); `{"state":"sent"}` or `502 MAIL_SEND_FAILED` with the failing step in `detail`; `409 MAIL_NOT_CONFIGURED` |

### Endpoint policies

All endpoints are under `/api/v1/orgs/{org}/sites/{site}/policy`. The pipeline is described in `docs/policy.md`.

| Endpoint | Permission |
|---|---|
| `GET /draft` | `policy.read` |
| `PUT`, `DELETE /draft/routes/{route}`, `PATCH /draft/security` | `policy.write`. The `revision` that was read is required in the body; if stale, `409 DRAFT_CHANGED` |
| `POST /assist/text` | `policy.read`. Suggests a draft from plain English text, writes no record. With `methods` it answers one route per method, merged with hand-entered `params` (`400 METHODS_INVALID`, `PARAMS_INVALID`) |
| `POST /draft/routes` | `policy.write`. Adds or replaces 1 to 16 routes in one transaction, one revision and one audit entry, or none; `revision` required (`400 ROUTES_INVALID`, `ROUTE_INVALID`, `409 DRAFT_CHANGED`) |
| `POST /import/openapi` | Preview `policy.read`, with `apply: true` `policy.write`. OpenAPI 3.0, 3.1 and Swagger 2.0 |
| `GET /export/openapi` | `policy.read`. The draft, or `?version=<id>`, as an OpenAPI 3.1 document; `?format=yaml`. `400 FORMAT_INVALID`, `404 VERSION_UNKNOWN` |
| `POST /simulate` | `policy.read`. Preview without side effects, at most 100 requests |
| `POST /draft/modes` | `policy.write`. Sets `observe` or `enforce` for several routes in one transaction and one audit entry, or for none; `revision` required |
| `GET /simulate/samples` | `audit.read`. Recent masked field samples of the site as requests for `POST /simulate` |
| `PUT`, `DELETE /tests/{name}`, `GET /tests` | `policy.write`, `policy.read` |
| `POST /versions`, `GET /versions`, `GET /versions/{version}` | `policy.write`, `policy.read`. The signed envelope is not returned to the user |
| `POST /versions/{version}/test` | `policy.write` |
| `POST /versions/{version}/observe`, `/rollout`, `/cancel` | `policy.publish` |
| `POST /versions/{version}/approve` | `policy.approve`, requires re-authentication |
| `POST /rollback` | `policy.publish`, requires re-authentication and a reason of 5 to 250 characters |
| `GET /rollout` | `policy.read` |
| `POST /promote` | `policy.write`. Diff (`apply: false`) or copy (`apply: true` with the target `revision`) of the routes and security settings into the draft of a site in another environment. `400 PROMOTE_TARGET_REQUIRED`, `PROMOTE_SOURCE_INVALID`, `404 PROMOTE_TARGET_UNKNOWN`, `VERSION_UNKNOWN`, `409 PROMOTE_SAME_ENVIRONMENT`, `PROMOTE_SOURCE_EMPTY`, `PROMOTE_NO_CHANGES`, `DRAFT_CHANGED` |
| `GET /promote/targets` | `policy.read`. Sites of other environments visible to the caller, the same hostname first |
| `GET /unseen` | `policy.read`. Request shapes without a route of the last 7 days with suggested observe-mode routes |

Common rejection codes: `ROUTE_INVALID` (details in the `detail` field), `DRAFT_EMPTY`, `NO_TESTS`, `TESTS_FAILED`, `STATE_INVALID`, `APPROVAL_REQUIRED`, `SECOND_APPROVER_REQUIRED`, `ROLLOUT_IN_PROGRESS`, `VERSION_STALE`, `NO_AGENTS`, `CANARY_NOT_CONFIRMED`, `NOT_CANCELLABLE`, `NOTHING_TO_ROLL_BACK`.

### Firewall connectors and operator restrictions

Routes under `/management/v1` take the organisation from the `X-Waf-Organization` header. Background, states and evidence levels are in `docs/waf-connectors.md`.

| Endpoint | Permission and result |
|---|---|
| `GET /management/v1/providers` | `connector.read`. The 13 catalogue profiles and the three custom kinds with their required settings, default mode `dry_run`, `verified_live` and the verification status |
| `POST /management/v1/connectors` | `connector.write`. Creates version 1 as a draft. Settings ending in `_ref` accept only `agent://secret/<name>`; anything that looks like a credential is refused with `SECRET_NOT_ALLOWED` |
| `GET /management/v1/connectors`, `GET /management/v1/connectors/{id}` | `connector.read`. Name, environment, region, agent group, versions, verified and missing permissions, quota, health, last test time, `network_wide` |
| `PATCH /management/v1/connectors/{id}` | `connector.write`, `If-Match: "<latest version>"`; a mismatch answers `412 VERSION_MISMATCH`. A change creates a new version that is not active until tested and activated |
| `POST /management/v1/connectors/{id}/test` | `connector.write`. Read-only capability, access and scope report produced by the worker |
| `POST /management/v1/connectors/{id}/activate` | `connector.write`, fresh sign-in. `409 VERSION_NOT_TESTED`, `409 SCOPE_NOT_PROVEN`; a network-wide version needs `acknowledge_network_wide` and the `restriction.network_wide` permission |
| `POST /management/v1/connectors/{id}/disable` | `connector.write`. Removes the connector from the agent |
| `POST /management/v1/restrictions/preview` | `restriction.approve`. Per target: masked requests, applicability, rollback plan; the duration and a single-use `approval_token`. No network access and no state change |
| `POST /management/v1/restrictions/{preview_id}/approve` | `restriction.approve`, fresh sign-in, same actor. `202` with the parent restriction id and one child action id per target. `409 PREVIEW_USED`, `409 PREVIEW_STALE`, `410 PREVIEW_EXPIRED`, `403 PREVIEW_NOT_YOURS`, `409 NETWORK_WIDE_CONFIRMATION_REQUIRED` |
| `GET /management/v1/restrictions`, `GET /management/v1/restrictions/{id}` | `restriction.read`. The local result combined with every agent action: state, evidence level, remote reference, check time, remaining time, attempts, error, overdue flag, and a summary of confirmed, pending and failed targets |
| `POST /management/v1/restrictions/{id}/revoke` | `restriction.approve`. A reason of 5 to 250 characters; one revoke task per target |
| `POST /management/v1/enforcement/halt`, `/resume` | `enforcement.halt`, fresh sign-in, reason. Level `adds` stops new provider writes, `all` also stops removals |
| `GET /management/v1/enforcement/status` | `restriction.read`. Stop level, queue depth, oldest job age, overdue removals, paused connectors, open alerts |

Agent-backed routes answer `503 AGENT_UNAVAILABLE` when no agent of the site is polling, `504 AGENT_TIMEOUT` when the command was not answered in time and `502` with the agent's code when the agent or the worker refused. Every write is audited with the previous and the new state; approval tokens and credentials never appear in the audit trail.

Roles: owner and admin manage connectors, approve and stop; only the owner may act on network-wide targets. `developer` manages connectors but cannot approve. `publisher` previews and approves but cannot manage connectors. `security_analyst` and `read_only` read. API keys can be granted the read permissions only.

### Agent endpoints

The agent listener (`:8444`) is separate from the panel and no host port is published.

| Endpoint | Identity |
|---|---|
| `POST /agent/v1/enroll` | Single-use enrollment code |
| `POST /agent/v1/join` | Join token of a site. `403 ENROLLMENT_REJECTED` for every unusable token without telling why, `429 ENROLL_RATE_LIMITED` per address and per token |
| `POST /agent/v1/renew`, `/agent/v1/heartbeat`, `/agent/v1/events`, `/agent/v1/policy/sync`, `/agent/v1/commands/sync` | Agent certificate |
| `POST /agent/v1/ai/samples` | Agent certificate. At most 32 masked samples for the background review; the answer carries the sampling settings of the organisation (`docs/ai-review.md`) |
| `POST /agent/v1/ai/decisions` | Agent certificate. Up to 8 masked samples of one request with trigger `inline`; `200` with one verdict per sample (`scored` with a score between 0 and 1, or `unavailable` with a class) or with `refused` and no verdicts when the call is not permitted (settings, `BUDGET_EXHAUSTED`, `PROVIDER_RATE_LIMITED`, `PROVIDER_UNAVAILABLE`, `PROVIDER_UNAUTHORIZED`, `PROVIDER_PAYMENT_REQUIRED`). A call without samples only checks whether calls are permitted. A call never waits for a free slot of the calls per minute. `400 DECISION_TOO_LARGE`. Nothing is stored in the review queue; the spend counts towards the monthly cap (`docs/model-decision.md`) |
| `POST /agent/v1/policy/unseen` | Agent certificate. At most 500 request shapes per call, no values (`docs/policy.md`). `400 UNSEEN_INVALID` refuses the call as a whole, `429 UNSEEN_RATE_LIMITED` above 30 calls a minute |
| `POST /agent/v1/usage` | Agent certificate. At most 60 minute records and 1 MiB per call. `200` with accepted, duplicates and open sequence gaps. Refused as a whole and never accepted later: `400 USAGE_INVALID`, `USAGE_STALE`, `USAGE_SEQUENCE_INVALID`, `409 USAGE_CONFLICT`. To be retried: `429 USAGE_RATE_LIMITED`, `USAGE_BUSY`, `USAGE_STORAGE_FULL`, `USAGE_FUTURE` (a minute more than two minutes ahead of the control clock), `503` |

## Internal endpoints

The agent's management listener (`AGENT_ADMIN_LISTEN`, default `:9444`) is open only to `control` and the test identity.

| Endpoint | Function |
|---|---|
| `POST /internal/v1/actions` | Creates a local action: `route_id`, `reason_code`, `ttl_seconds` |
| `GET /internal/v1/outcomes?limit=N` | Reads the latest records in the outcome queue |
| `GET /internal/v1/api/decisions/{request_id}` | Reads the HTTP decision in the replay window |
| `GET /internal/v1/decisions/{request_id}` | Reads the record of the in-process decision |
| `GET /metrics` | Counters and duration distributions |
| `GET /internal/v1/waf/connectors`, `/internal/v1/waf/actions`, `/internal/v1/waf/stats` | Active connectors (references only), external actions and queue statistics of this agent's scope |
