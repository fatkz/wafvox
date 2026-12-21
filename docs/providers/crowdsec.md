# CrowdSec Local API (`crowdsec`)

Status: local contract passed

This connector has not been tested against a live CrowdSec Local API (LAPI) installation. Every behaviour below was proven only against the local contract server `internal/waf/providers/crowdsec/crowdsecfake`.

An unlicensed product cannot be considered live-tested: the Security Engine and LAPI are open source, but if the bouncer that enforces the decision or a Console feature depends on a paid plan, a trial made on an installation without a valid subscription does not substitute for a live test and does not change the status line in this document.

## Product, version and customer prerequisite

- Product: the Local API inside the CrowdSec Security Engine. The connector connects to LAPI with a "machine" (log processor) identity and produces local decisions; the component that enforces the decision is the customer's bouncer.
- Version: the endpoint definitions were compared with `localapi_swagger.yaml` on the `master` branch of the `crowdsecurity/crowdsec` repository (Swagger 2.0, `basePath: /v1`, document version 1.0.0) and with the v1.8 documentation. No official SDK was used.
- The connector does not install a bouncer and does not change profiles or scenarios. The customer prepares the following in advance:
  1. A machine identity dedicated to the connector, for example `cscli machines add wafvox-worker-01 --password <password>`.
  2. At least one bouncer that pulls decisions from LAPI.
- Bouncers enforce the decision IP-wide. Hostname, method and path conditions cannot be added to a decision; route scope is therefore not supported (`ROUTE_SCOPE_NOT_SUPPORTED`).

## Settings

| Key | Format | Meaning |
| --- | --- | --- |
| `lapi_ref` | `agent://secret/<name>` | Name of the LAPI address entry in the worker's local configuration. Queue lane `crowdsec:<lapi_ref>`. The address itself arrives through `Deps.Endpoint`; the connector does not resolve this reference from the vault. |
| `bouncer_scope` | `ip_wide_acknowledged` or `route_only` | A decision is sent only when it is `ip_wide_acknowledged`. When it is `route_only`, `Add` returns `unsupported` / `ROUTE_SCOPE_NOT_SUPPORTED` without sending any request. |
| `identity_ref` | `agent://secret/<name>` | Machine identity in the vault: exactly `{"machine_id":"...","password":"..."}`. A document carrying any other field is rejected. |

- The key set is exact: a missing or extra key prevents the connection from opening.
- The LAPI address is the single base address in `Deps.Endpoint`. It must be `https`; plain `http` is accepted only on a loopback address (`127.0.0.0/8`, `::1`, `localhost`), because the password and the token travel over this connection. The address may carry a path prefix in front of `/v1`.
- If `Deps.Endpoint` is empty the root is `http://127.0.0.1:8080`.
- `cfg.Mode` is not checked in the connector; the mode gate is in the job layer.

## Minimum permission

- A single machine identity (username and password). According to the authentication documentation machines can read, create and delete decisions; bouncer API keys can only read.
- Privileges used by the connector: `watchers:login`, `alerts:read`, `alerts:write`, `decisions:delete`.
- LAPI has no narrower per-machine privilege: the same identity could also delete decisions from other sources. The connector does not do that (see "Ownership evidence" below), but the password must be protected accordingly.
- `Test` is read-only: it proves the login and the `alerts:read` privilege. Write and delete privileges cannot be proven by a read-only probe.

## API

- Root: `<lapi>/v1`. Every request except login carries `Authorization: Bearer <token>`. Every request has `Accept: application/json` and `User-Agent: wafvox-connector/1`; requests with a body have `Content-Type: application/json`.
- The per-request deadline is 10 s and the response read limit is 1 MiB. Redirects are not followed.

| Operation | Wire calls (in order) |
| --- | --- |
| Login | `POST /v1/watchers/login` with body `{"machine_id":"...","password":"..."}` → `{"code":200,"expire":"<RFC 3339>","token":"..."}`. The token is kept in memory until 60 s before the `expire` instant. If `expire` cannot be read the token is not stored. |
| Read | `GET /v1/alerts?decision_type=ban&has_active_decision=true&ip=<address>&limit=100` |
| `Add` | Read → `POST /v1/alerts` (one alert, one decision; expected `201`) → read |
| `Status` | Read |
| `Remove` | Read → `DELETE /v1/decisions/{decision ID}` (expected `200`; `404` counts as absence) → read |
| `Members` | `GET /v1/alerts?decision_type=ban&has_active_decision=true&limit=500&origin=<owner>` |
| `Test` | Login (if there is no token) → `GET /v1/alerts?decision_type=ban&has_active_decision=true&limit=1&origin=<owner>` |

The `POST /v1/alerts` body has the same skeleton as `cscli decisions add`:

```json
[{
  "scenario": "<owner> <action>", "scenario_hash": "", "scenario_version": "", "message": "<owner> <action>",
  "events_count": 1, "start_at": "<now>", "stop_at": "<now>", "capacity": 0, "leakspeed": "0",
  "simulated": false, "events": [], "remediation": true,
  "source": {"scope": "Ip", "value": "<address>", "ip": "<address>"},
  "decisions": [{"origin": "<owner>", "type": "ban", "scope": "Ip", "value": "<address>", "duration": "<seconds>s", "scenario": "<owner> <action>"}]
}]
```

- Deletion is made only by decision ID. `DELETE /v1/decisions?ip=...`, `DELETE /v1/decisions?range=...` and `DELETE /v1/alerts...` are not used on any path.
- If the token has become invalid (`401`) the token is discarded, a single new login is made and the request is repeated. A second `401` or a rejected login becomes `auth` / `AUTH_REJECTED`.

### Why `GET /v1/decisions` is not used

In the Swagger definition `GET /v1/decisions` is protected only by `APIKeyAuthorizer` (a bouncer API key), while `DELETE /v1/decisions/{id}`, `POST /v1/alerts` and `GET /v1/alerts` are protected by `JWTAuthorizer` (a machine token). The authentication documentation also says bouncer keys can only read decisions. So that the connector works with a single identity, membership is read through `GET /v1/alerts`; the decision's ID, origin, scenario, scope, value and remaining duration are taken from the `decisions` array inside the alert.

### Error mapping

| Observation | Result |
| --- | --- |
| Connection could not be established | `temporary` / `CONNECT_FAILED` |
| `POST /v1/alerts` or `DELETE` was sent, no response arrived and the re-read also failed | `unknown` / `RESPONSE_LOST` |
| Read was interrupted midway | `temporary` / `READ_INTERRUPTED` |
| Server certificate could not be verified | `auth` / `TLS_REJECTED` |
| Alert count reached the limit (may be truncated) | `rejected` / `RESULT_TRUNCATED` |
| A required decision field is missing, or the duration or value cannot be parsed | `temporary` / `MALFORMED_RESPONSE` |
| `201` arrived but the decision is not visible (example: the address is on the LAPI allowlist) | `rejected` / `DECISION_NOT_CREATED` |
| Other status codes | `waf.FromHTTP` (429 and `Retry-After`, 401/403, 5xx, other 4xx) |

If the identity in the vault cannot be resolved `auth` / `IDENTITY_UNAVAILABLE` is returned; if its format is malformed `auth` / `IDENTITY_INVALID` is returned and the network is not touched. Errors carry no response text, password or token.

## Duration

- Provider-side expiry is supported. `duration` is the remaining time at request time (`ExpiresAt - now`), rounded down to the second; it is never longer.
- If the remaining time is shorter than one second or the membership has expired no request is sent: `rejected` / `MEMBER_EXPIRED` (not even a login is made).
- `ProviderExpiry` is computed from the remaining duration read and does not exceed the `ExpiresAt` value in the `Add` response.
- Local expiry applies as well: the job layer calls `Remove` when the duration ends; if the decision has already expired the result is `absent` + `removal_checked`.

## Quota and rate limit

- The Swagger definition has no rate limit or quota; if `429` arrives it is passed on as `rate_limited` with `Retry-After`.
- Alert search has no paging token, only `limit`. The connector sends the limit explicitly and, if the response carries as many alerts as the limit, treats the result as truncated and returns an error; a truncated result never counts as absence. The limit is 100 alerts for a single address and 500 for the member listing.

## Concurrency model

- There is no lock or version token; every `POST /v1/alerts` produces a new decision. To avoid producing duplicate decisions `Add` reads first and does not write if the decision of the same action exists. The caller must queue the writes on the `crowdsec:<lapi_ref>` lane.
- The write is synchronous: after `201` the decision is read again immediately and the result is `present` + `membership_checked`. `pending` is not produced; `member.Pending` is not used.
- After a write whose response was lost, a re-read is made immediately; if the decision is visible the operation counts as a success. If the re-read fails as well `unknown` / `RESPONSE_LOST` is returned; the retry recognizes the decision by the scenario marker and does not produce a second decision.
- The evidence level is limited to `membership_checked`: whether the bouncer has pulled the decision cannot be read with a machine identity (`ENFORCEMENT_NOT_VERIFIABLE`).

## Ownership evidence

- The decision's `origin` field is `Deps.Owner` and its `scenario` field is `Deps.Owner + " " + ActionID` (example origin `wafvox:demo/test`, scenario `wafvox:demo/test act_01KCA0010099`).
- A decision is ours only if all of the following are true: `origin` is exactly `Deps.Owner`, `scenario` starts with `Deps.Owner + " "`, the scope is `Ip`, the type is `ban`, the decision is active and it is not a simulation (`simulated`).
- Decisions are per action. If `member.RemoteRef` is set only the decision with that ID belongs to this membership; if it is empty, the decision whose scenario equals this action's marker does. A decision of another of our actions for the same address counts neither as this membership's nor as foreign; the new action gets its own decision and is deleted by its own ID.
- An active `ban` decision from another origin that covers the address (the same address or a `Range` containing it) is foreign: `Add` does not write and returns `present` / `foreign`. Other types such as `captcha` and expired decisions do not stop the add.
- `Remove` sends `DELETE /v1/decisions/{id}` only if `member.Claimed` is true and the decision found meets the conditions above. If `RemoteRef` points to a decision of another origin nothing is deleted. If our decision was deleted the result is `absent` + `removal_checked` even if another origin's decision for the same address continues; that decision is not touched and the next `Status` returns `present` / `foreign`.
- A membership arriving from reconciliation that carries only the address and `RemoteRef` can also be deleted; a delete request carrying neither `RemoteRef` nor `ActionID` becomes `rejected` / `MEMBER_INVALID`.

## Not supported and limits

- There is no route scope: `Capabilities.RouteScope` is always false, and `Test` always returns `ScopeOK: false` and `ROUTE_SCOPE_NOT_SUPPORTED`. `bouncer_scope: ip_wide_acknowledged` does not change this; it only records that the IP-wide block was knowingly accepted (`IP_WIDE_ACKNOWLEDGED`) and the limit stays visible.
- A machine identity sees only decisions whose alert source is this address (or, if LAPI returns it, a range containing it). Decisions coming from community blocklists (CAPI, lists) are not visible in this query (`FOREIGN_DECISIONS_PARTLY_VISIBLE`); while such a decision exists the connector produces its own decision as well. Because deletion is made only by our own ID the other decision is not affected.
- No range decision is produced; only a single IPv4 and a single IPv6 address. An IPv4-mapped IPv6 address is written as IPv4.
- The LAPI unix socket (`listen_socket`) and machine authentication with a TLS client certificate are not used.
- Machine registration, bouncer registration, alert deletion and allowlist management are not performed.
- If we have more than 500 active decisions `Members` returns `RESULT_TRUNCATED`.

## What could not be verified

- No behaviour was tried on a real LAPI.
- Swagger defines the `origin` field with the examples "cscli, crowdsec"; the documentation does not state explicitly that a custom origin value is accepted. If it is not accepted the `POST` is rejected or the decision is not visible and the connector returns an error; it does not mistakenly claim another origin's decision.
- Swagger says `403` for a failed login; some versions are known to return `401`. Both are mapped to `auth`.
- The documentation does not say that the `ip` filter of `GET /v1/alerts` also returns alerts whose source is a range containing the address. The connector evaluates every returned decision itself and recognizes ranges, but does not rely on this.
- That community blocklist decisions do not appear under the `ip` filter because their alert source is not a single address was inferred from the product's known behaviour, not from the documentation; the `FOREIGN_DECISIONS_PARTLY_VISIBLE` limit rests on this inference.
- That the value `limit=0` means "all" appears only in the `cscli alerts list` documentation; the connector does not use this value.
- The documentation does not say whether the body is `null` or `[]` on an empty result; both count as an empty list.
- Swagger does not state that the decision's `duration` field is returned in Go duration notation (`9m59s`); any other notation becomes `MALFORMED_RESPONSE` and does not count as absence.
- The allowlist documentation says the local alert is dropped; the `POST /v1/alerts` response code in that case is not in the documentation. Whatever the code, the connector reports the decision not being visible as `DECISION_NOT_CREATED`.
- Console sharing settings can share custom scenario names with the central API; our scenario name carries the tenant and the action ID. This behaviour could not be verified; the operator should review the sharing settings.
- The `http://127.0.0.1:8080` root used when `Deps.Endpoint` is empty is the common installation default; the configuration documentation gives only the `host:port` form, and its default port could not be verified in this audit.

## Sources

Audit date: 2026-12-18.

- https://raw.githubusercontent.com/crowdsecurity/crowdsec/master/pkg/models/localapi_swagger.yaml (endpoints, authorization types, `Alert`, `Decision`, `WatcherAuthRequest`, `WatcherAuthResponse`)
- https://crowdsecurity.github.io/api_doc/lapi/ (Swagger UI)
- https://docs.crowdsec.net/docs/local_api/intro
- https://docs.crowdsec.net/docs/local_api/authentication (machine and bouncer privileges)
- https://docs.crowdsec.net/docs/local_api/bouncers
- https://docs.crowdsec.net/docs/local_api/centralized_allowlists
- https://docs.crowdsec.net/docs/configuration/crowdsec_configuration (`listen_uri`, `listen_socket`)
- https://docs.crowdsec.net/docs/cscli/cscli_decisions_add/
- https://docs.crowdsec.net/docs/cscli/cscli_alerts_list/
- https://docs.crowdsec.net/docs/cscli/cscli_machines_add/
- the `crowdsec` profile in `connectors/providers.json`
