# Security session and repeated rejections

The agent counts definite security rejections that come from the same visitor. When the threshold is exceeded it first opens an incident, then restricts only that session and only that route for 10 minutes. An address-level restriction starts only if all of the additional trust conditions are met. This document describes the behaviour of stage 08.

## Security session

| Property | Value |
|---|---|
| Cookie | `__Host-wafsid`, `Path=/; Secure; HttpOnly; SameSite=Lax`, no `Domain` |
| Identity | 192-bit cryptographically random value |
| Verification | The token is signed with the agent's key using HMAC-SHA-256; the agent verifies it without going to the database |
| Lifetime | 30 minutes of inactivity, 24 hours absolute. Both are checked on the server side |
| Alias | Records and counters carry not the raw identity but an HMAC alias derived with an environment-specific key (`session_ref`, 64 hexadecimal characters) |

Rules

- The session is opened on the browser's first navigation request (`Sec-Fetch-Mode: navigate`, or `Accept: text/html` if that header is absent). Background requests, API clients and command-line tools do not receive a cookie; if they carry no cookie they are tracked anonymously by address only.
- A response that has a cookie added cannot enter a shared cache: `public` and `s-maxage` are removed from `Cache-Control` and `private` is added. The headers of a response with no cookie added are not touched.
- The cookie is not forwarded to the origin and is not scanned by the rule set. The security session grants no authority in the application.
- An active session is renewed every 5 minutes at the earliest. The renewal is added only to navigation responses and to responses that are already `private` or `no-store`.
- A cookie that is invalid, expired, produced with another environment's key, sent twice or revoked is not counted as a session.
- A new cookie does not reset the address counter. Session and address counters are separate.

### Sign-in, privilege change and sign-out

The `session` field is written on the route in the policy. When the origin returns a status below 400 on that route, the agent does the following.

| Value | Behaviour |
|---|---|
| `renew` | Issues a new cookie with a new identity and writes the old session to the revocation list until the end of its absolute lifetime. For sign-in and privilege change routes |
| `revoke` | Deletes the cookie and revokes the session. For the sign-out route |

The revocation list is kept in the state store and reaches all agents by publication; the agent that performs the operation applies the revocation immediately.

### Key

The key is generated at installation and is in the `session/hmac.key` file, which only the agents can read. All agents of the same environment use the same key, so a cookie issued by one agent is verified by another. If the key changes, open sessions become invalid and the visitor receives a new session on the next navigation. In the local demo the cookie works only over HTTPS: make the `.local/pki/ca.crt` root certificate known to the browser or use `curl --cacert .local/pki/ca.crt`.

## Which rejection is counted

A rejection is counted only if all of the following conditions are met. The conditions are checked in order, and the first condition that is not met is written to the `enforcement` field of the decision record.

| Order | Condition | If not met |
|---|---|---|
| 1 | The rejection does not come from an existing restriction | `ACTIVE_RESTRICTION` |
| 2 | The route is in `enforce` mode | `NOT_ENFORCED` |
| 3 | The decision has a security origin | `ORIGIN_NOT_SECURITY` |
| 4 | The decision is `block` | `ACTION_NOT_BLOCK` |
| 5 | The rejection was actually applied | `NOT_APPLIED` |
| 6 | The rule is from an approved policy | `RULE_NOT_APPROVED` |
| 7 | A threshold is defined for the severity (by default only `HIGH`) | `SEVERITY_NOT_ELIGIBLE` |
| 8 | The decision time is not more than 5 seconds ahead of the clock | `FUTURE_EVENT` |
| 9 | The decision time is inside the window | `STALE_EVENT` |
| 10 | There is a session or a verified address | `NO_SUBJECT` |
| 11 | The same report has not arrived before | `DUPLICATE_EVENT` |
| 12 | The same decision has not been counted before | `DUPLICATE_DECISION` |

As a result, validation errors, 403, 404, 429 and 5xx responses from the application, matches in observation mode and in shadow, decisions that could not be applied and rejections produced by the restriction itself do not enter the counter. Multiple rule matches in one request and a repeated report of the same decision count as a single rejection. For a counted rejection the `enforcement` value is `counted`.

Whether an event counts is decided only by its `mode`, `origin`, `action`, `applied` and `approved_rule` fields, its severity, its time and its identifiers; the status code returned by the application is not an input. The agent does report a located request that the application answered with a status of 400 or above, carrying the decision's own origin and action. A 403 from the application is therefore excluded because its decision has `origin: policy` and `action: allow` (`ORIGIN_NOT_SECURITY` in enforce mode, `NOT_ENFORCED` in observe mode), and the `upstream_status` field of counter case S11 in `tests/fixtures/threshold-scenarios.json` is descriptive only: the scenario runner does not read it.

Condition 6 is decided by what the agent is allowed to load, not per request: the agent has no per-rule approval flag and reports `approved_rule: true` for every rejection, so `RULE_NOT_APPROVED` does not occur on agent traffic. The agent applies only bundles signed with the installation's policy key and bound to its organisation, environment and site, and the management service offers an agent only the active or canary version of its site. In a production environment a version can become canary or active only after approval by a second person, so every enforcing rule there comes from an approved version. This is a limit elsewhere: in a test environment approval is optional (K-038), and the local starter bundle that an agent loads when `AGENT_BOOTSTRAP` is not `off` is signed but passes no approval step; rejections by such rules are counted like any other.

The counter key consists of the organisation, environment, domain name, method, route template, rule family and severity. Within the same scope separate counters are kept for the session and for the address. The address is counted only if it is verified (direct connection or trusted proxy). The server's decision time is used as the time, and the window has the form `(now − duration, now]`.

## Thresholds

| Trigger | Result |
|---|---|
| First definite security violation | The request is stopped and the outcome is recorded |
| 3 eligible rejections within 60 seconds | An incident is opened. Later rejections are added to the same incident |
| 5 eligible rejections within 120 seconds in the same session | That session is restricted for 10 minutes on that route only |
| 5 eligible rejections within 120 seconds from the same address | The trust conditions below are evaluated |

An address restriction requires all of the conditions: the address is verified, it is not on the protected address list, it is an address known to be dedicated, independent evidence exists, automation is enabled in the environment and at least one authorised target can protect the same scope. If the conditions are met, a 10-minute local address restriction (the main restriction record) and a single insertion job for each authorised target are produced. If they are not met the address is not restricted: if the session threshold has been reached the restriction stays limited to the session, and if the rejections are spread over several sessions an operator review is opened.

Restriction rules

- A restriction ends 600 seconds after it starts; at the moment of expiry it is no longer active.
- Requests blocked by the restriction are not counted and do not extend the duration. While a restriction is active no second restriction or job is produced.
- A restricted request receives `403` without entering evaluation. The decision record contains `origin: active_restriction`, `rule_id: session-restriction-v1` or `ip-restriction-v1`, and `reason_code: RESTRICTION_ACTIVE`. No detail is given to the client.
- A restriction applies only to the domain name, method and route for which it was produced. The same session keeps using other routes.

### Multiple agents

The counter update, the threshold check and the creation of the restriction are a single atomic operation in the state store. Even if two agents report at the same moment, one restriction, one expiry time and one job per target are created. Agents keep the active restrictions in memory: no store call is made on the request path. The list is refreshed immediately by publication and additionally every two seconds. If the store cannot be reached, the restrictions in memory continue to be applied; new rejections are still blocked but cannot be counted (`STORE_UNAVAILABLE`).

Restrictions and counters are stored in the state store; when an agent restarts it reads the active restrictions before accepting its first request. Store durability is at the level of one write to disk per second: the counts of the last second just before a store crash can be lost.

## Independent evidence for an address restriction

A repeated match of the same signature is not counted as evidence. Independent evidence is a time-limited abuse mark recorded by an authorised analyst.

```
PUT /internal/v1/enforcement/evidence
{ "ip": "203.0.113.7", "dedicated": true, "ttl_seconds": 3600, "note": "Analyst confirmed the abuse" }
```

`dedicated: true` also declares that the address is not shared. Without the declaration the address is treated as a shared network and the automatic address restriction stays off. The identity that recorded the mark and the expiry time are written to the agent log.

| Setting | Meaning |
|---|---|
| `AGENT_AUTOMATION=1` | Enables address automation in the environment. Off by default |
| `AGENT_ENFORCE_TARGETS` | List of authorised targets that can protect the same scope. If empty, no address restriction is produced |
| `AGENT_PROTECTED_IPS` | Protected address ranges. If empty, the private network, loopback and carrier NAT ranges are protected. Ranges can be added in the form `default,198.51.100.0/24` |
| `AGENT_SESSIONS=off` | Turns off the security session cookie. Counters work with the address only |

Delivery to an external provider is added in stage 09. In this stage the job is only planned and listed.

## Operator endpoints

They are on the agent's management listener (`:9444`, mutual TLS).

| Endpoint | Purpose |
|---|---|
| `GET /internal/v1/enforcement/restrictions` | Active, expired and revoked restrictions, newest first |
| `POST /internal/v1/enforcement/restrictions/{id}/revoke` | Removes the restriction immediately, with a reason |
| `GET /internal/v1/enforcement/jobs` | Planned external jobs |
| `GET /internal/v1/enforcement/counts` | Count within the window for a scope, session and address |
| `GET`, `PUT /internal/v1/enforcement/evidence`, `DELETE /internal/v1/enforcement/evidence/{address}` | Abuse marks |

A manually revoked restriction affects only its own scope. Rejections from before the revocation do not produce a restriction again; a new restriction requires five new eligible rejections after the revocation.

Metrics on the `/metrics` endpoint: `waf_enforcement_events_total{result}`, `waf_enforcement_restrictions_created_total{kind}`, `waf_enforcement_incidents_opened_total`, `waf_enforcement_reviews_opened_total`, `waf_enforcement_jobs_planned_total`, `waf_enforcement_store_errors_total`, `waf_requests_total{action="block",origin="active_restriction"}`, `waf_enforcement_restriction_propagation_seconds`, `waf_enforcement_revocation_propagation_seconds`.

The propagation histograms measure the time between a restriction or revocation being recorded by one agent and applied by another. `waf_enforcement_restriction_propagation_seconds` covers new restrictions, `waf_enforcement_revocation_propagation_seconds` covers revocations. The histograms use fixed bounds and carry no labels. The agent records a sample only when it observes a change that originated on another agent; restrictions and revocations created locally are excluded. The specification target is p99 at most one second locally.

## Through the decision service

The adapter sends its own session alias in the `client.session_ref` field. A rejection is counted only after the adapter confirms with `POST /v1/outcomes` that it was applied. The count uses the time and data of the recorded decision, not of the confirmation. For a restricted session or address the `POST /v1/decide` response carries `origin: active_restriction`.

## Acceptance data

Each of the 18 scenarios in `tests/fixtures/threshold-scenarios.json` runs as a separate test on the in-memory store and on the real state store. The same scenarios are also repeated with concurrent reports through two counter engines.

## Limits

- A visitor who deletes the cookie leaves the session restriction. In that case the address counter keeps working, while the address restriction depends on the conditions above.
- When a session is renewed (`renew`) the counter of the new session starts from zero.
- In this stage incident and review records are visible in the agent log and in the metrics. They move to the panel in stage 12.
