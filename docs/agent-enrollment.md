# Agent enrollment

The agent connects to the control service with a single-use enrollment code, or with a join token when replicas must enrol unattended, and obtains a client certificate for a key it generates itself. The private key never leaves the machine the agent runs on.

## Flow

1. A site is created in the panel or through the API and domain ownership is verified. No enrollment code is issued for an unverified site.
2. `POST /api/v1/orgs/{org}/sites/{site}/enrollment-codes` shows the enrollment code once. The code is valid for 15 minutes, is single-use and is stored in the database as a digest. A site can have at most ten unused codes at the same time.
3. The enrollment command is run on the agent machine.

   ```
   AGENT_CONTROL_URL=https://<control address>:8444 \
   AGENT_ENROLL_CODE=<code> \
   agent enroll
   ```

   The agent generates a key pair and a certificate signing request, calls `POST /agent/v1/enroll`, checks that the returned certificate matches its own key and the agent identity, and writes the identity to the `AGENT_STATE_DIR` directory (default `/var/lib/waf-agent`) with mode 0600.
4. Once `agent serve` finds the identity it sends `POST /agent/v1/heartbeat` every 30 seconds: installed version, active policy version and health status.

If the command is run again while an enrolled identity exists, no new enrollment takes place and the code is not spent.

## Environment variables

| Variable | Meaning |
|---|---|
| `AGENT_CONTROL_URL` | Agent listener of the control service. If empty, the agent runs without connecting to the control service |
| `AGENT_CONTROL_CA` | Root certificate file that verifies the control service |
| `AGENT_CONTROL_SERVER_NAME` | Name expected in the server certificate, defaults to the host name of the address |
| `AGENT_ENROLL_CODE`, `AGENT_ENROLL_CODE_FILE` | Enrollment code, or a file containing the code |
| `AGENT_JOIN_TOKEN_FILE` | File containing a join token. No default; when empty the agent never joins by itself. See "Join tokens" |
| `AGENT_STATE_DIR` | Persistent directory where the agent identity is stored |
| `AGENT_NAME` | Name shown in the panel |

## Join tokens

A single-use code suits one machine that an operator installs by hand. A pool of replicas that is replaced on every rollout and resized by an autoscaler needs a credential that a new replica can use without an operator. That credential is the join token.

| Property | Value |
|---|---|
| Scope | One verified site of one organisation. An agent that joins with it becomes an agent of that site |
| Who creates and revokes it | Owner or admin, signed in with a session. Creation needs a session that was confirmed in the last ten minutes. Management keys cannot create or revoke join tokens |
| Shown | Once, in the response of the creation call. Only a SHA-256 digest is stored; the control service cannot show the token again |
| Form | `wafj_`, 16 hexadecimal characters that select the token, `_`, 64 hexadecimal characters of secret (256 random bits) |
| Lifetime | Chosen at creation, `expires_in_hours` between 1 and 2160 (90 days). There is no default; the field is required |
| Uses | Optional `max_uses` between 1 and 10000. Without it the token can be used any number of times until it expires or is revoked |
| Label | Required, 1 to 80 printable characters. It is shown as the origin of every agent that joined with the token |
| Limit | At most 20 usable tokens per site at the same time |
| Record | Use counter, time of the last use, number of refused attempts that presented the correct secret, time of the last refusal |
| Audit | `join_token.create`, `join_token.use` (one per joined agent, actor is the agent), `join_token.revoke`, and the ordinary `agent.enroll` record with the token identifier |

Routes:

| Route | Permission | Result |
|---|---|---|
| `POST /api/v1/orgs/{org}/sites/{site}/join-tokens` | `agent.enroll` and the role owner or admin, re-authenticated session | `201` with `id`, `site_id`, `label`, `status`, `created_at`, `created_by`, `expires_at`, `max_uses`, `uses` and, only here, `token` |
| `GET /api/v1/orgs/{org}/sites/{site}/join-tokens` | `agent.read` | `200` with up to 200 tokens of the site, newest first, including expired and revoked ones. Fields as above without `token`, plus `last_used_at`, `refused_attempts`, `last_refused_at`, `revoked_at`. `status` is `active`, `expired`, `revoked` or `exhausted` |
| `POST /api/v1/orgs/{org}/sites/{site}/join-tokens/{token}/revoke` | `agent.revoke` (owner and admin), session | `200` with `id`, `status`, `revoked_at`, `already_revoked`. The body may carry a `reason` of 5 to 250 characters |
| `POST /agent/v1/join` | none; the token is the credential | `201` with the same body as `POST /agent/v1/enroll`. Request fields: `token`, `csr`, `name`, `version` |

Request body of the creation call:

```
{"label": "autoscaled pool", "expires_in_hours": 720, "max_uses": 200}
```

### What the agent does

`agent serve` reads `AGENT_JOIN_TOKEN_FILE` only when it has no valid identity: the state directory holds no identity, the stored identity cannot be read, or its certificate has expired. It then generates a fresh key pair, calls `POST /agent/v1/join` with a name taken from `AGENT_NAME` or, when that is empty, from the host name (at most 80 printable characters), stores the identity in `AGENT_STATE_DIR` and continues with the normal link round. With a valid stored identity the file is never read and the token is never sent. `agent enroll` does not use join tokens.

An agent that joined with a token is an ordinary agent: the same 30 day certificate, the same renewal after two thirds of the lifetime, the same revocation and the same heartbeat. Revoking or exhausting the token afterwards does not affect agents that already joined.

A revoked agent does not join again by itself while its certificate is still valid. On Kubernetes a replacement pod starts with an empty state directory and joins as a new agent, so an operator who wants to keep a site closed revokes the token as well.

## Task handover on agent removal

When an agent is revoked through `POST /api/v1/orgs/{org}/agents/{agent}/revoke`, the control plane picks another connected agent of the same site and environment as a successor and sends it an `ownership.handover` command. Every time-limited external block that the departing agent owned is transferred to the successor with its original absolute expiry and idempotency keys, so nothing is added twice and every pending removal still executes.

If no connected agent can take the work, the removal still completes, the tasks are marked ownerless and an alert of kind `task_ownerless` is raised. The alert stays open until an agent takes the tasks over or an operator resolves it. The audit record for `agent.revoke` lists the successor, the number of handed-over tasks, and the number of ownerless tasks.


When a join fails the agent stays without an identity, which in managed mode means not ready, and retries:

| Failure | Log line (the token is never printed) | Retry |
|---|---|---|
| Control service unreachable, or any other error | `join failed: ...` once per distinct error | Backoff from 2 seconds, doubling up to 5 minutes, each pause between half and the full value |
| `429` | `join attempts are rate limited by the control plane` | Same backoff, never shorter than the `Retry-After` of the response or 30 seconds, at most 15 minutes |
| `403` | `join token in <file> was refused by the control plane: it is unknown, expired, revoked or used up; create a new join token and replace the file` | The file is checked every 15 seconds and a changed token is used at once; the same token is presented again every 5 minutes |
| File missing or not a join token | `join token file <file> could not be read` or `... does not hold a join token` | The file is checked every 15 seconds; no request is sent |

The agent exports `waf_agent_join_attempts_total` and `waf_agent_join_refusals_total` on the management listener when a join token file is configured.

### Rotation, revocation and exhaustion

- Rotate: create a new token, replace the content of the file (on Kubernetes the Secret; mounted Secret files are updated in place), then revoke the old token. Running agents are not affected; they hold their own certificates.
- Revoke: the revoke route. From that moment every join with the token is refused. Agents that already joined keep working until they are revoked themselves.
- Exhausted, expired or revoked token in use: new replicas log the `403` line above and stay not ready; the pool keeps its current size. In the token list the token shows `status` `exhausted` (or `expired`, `revoked`), `uses` equal to `max_uses`, and `refused_attempts` together with `last_refused_at` keep rising while replicas still present it. The counter only counts attempts that presented the correct secret.

### What the control service checks

- The answer to an unusable token is always `403 ENROLLMENT_REJECTED` with the same body, whether the token is unknown, expired, revoked, exhausted, belongs to a deleted organisation or carries a wrong secret. A token that does not have the form above is answered with `400 TOKEN_INVALID`.
- The presented token is hashed and compared with the stored digest in constant time before the claim step runs. An unknown selector is compared against a fixed decoy.
- Limits: 30 join attempts per client address (IPv6: per /64) in 15 minutes, and 120 attempts per token selector in 15 minutes from all addresses together. Both answer `429 ENROLL_RATE_LIMITED`. The second limit also bounds a scale-out: more than 120 replicas joining with one token inside 15 minutes wait for the window.
- The claim runs in one transaction that locks the token row: the use counter cannot exceed `max_uses` under concurrent joins, and an invalid certificate signing request does not spend a use.
- Row-level security confines the token table to the organisation. The application role can read neither the selector nor the digest and can change only the revocation columns; lookup and claim run through two database functions.

## Inactive agents and cleanup

A replica that is gone leaves an agent record behind. Its certificate expires 30 days after the last renewal at the latest.

- `GET /api/v1/orgs/{org}/agents` marks such a record with `inactive: true`: the agent is not revoked and has no certificate that is still valid. The field `origin` tells how the agent enrolled: `{"kind": "join_token", "join_token_id": "...", "label": "..."}` or `{"kind": "enrollment", ...}` with empty identifier and label.
- Cleanup removes an agent of an organisation when all of the following hold: it is not revoked, every certificate it ever held expired more than the retention period ago, it was enrolled and last seen before that, and no usage stream of it is still stored. The last condition leaves the usage retention in charge of metering data; such an agent is removed after its streams were removed.
- An agent that is merely offline is not touched: its certificate is still valid, or expired less than the retention period ago.
- Revoked agents are kept as a record.
- Every removal writes an `agent.expire` audit record with actor type `system`.
- The retention period is set on the control service with `CONTROL_AGENT_RETENTION`: default `7d` (168 hours), minimum `24h`, maximum `365d`, `off` disables the cleanup. Hours (`240h`) and days (`14d`) are accepted.
- The cleanup has no timer of its own. It runs for one organisation, at most once per hour and control service process, when that organisation lists its agents or one of its sites enrols or joins an agent, and removes at most 500 agents per run.

## Certificate

| Property | Value |
|---|---|
| Issuer | A separate certificate authority used only for agent identities. It is independent of the root of the local service certificates |
| Subject | Agent identity. The name, domain name and extensions in the request are ignored |
| Usage | Client authentication only |
| Lifetime | 30 days |
| Renewal | When two thirds of the lifetime has passed the agent obtains a certificate for a new key with `POST /agent/v1/renew`; the old certificate is revoked |
| Accepted keys | ECDSA P-256, P-384, Ed25519, RSA 3072 bits and above |

On every agent request the control service looks up the certificate serial number in the database. A certificate that is revoked, expired, unknown or issued by another authority receives 403. A request without a certificate receives 401.

## Revocation

`POST /api/v1/orgs/{org}/agents/{agent}/revoke` requires a reason and re-authentication. All certificates of the agent are revoked. A revoked agent cannot send heartbeats, renew its certificate or send events. The operation is written to the audit log together with its reason.

When the control connection is lost or the certificate is revoked, the agent keeps protecting traffic with the verified policy it holds. The decision path does not depend on the control service.

## What the panel shows

`GET /api/v1/orgs/{org}/agents` returns, for every agent, the identity, site, name, status, installed version, active policy version, health, enrollment time, last connection time, certificate expiry and whether it is connected. An agent whose heartbeat arrived in the last 90 seconds is considered connected.

## Local demo

In the demo stack two agents enroll themselves without needing an enrollment code. This path is open only while `CONTROL_DEMO=1`: the agent calls `POST /agent/v1/enroll-demo` with the local certificate issued by the installation and is attached to the demo site. The demo site is created automatically when the first organisation is created. In a production configuration this endpoint returns 404 and the local root certificate is not accepted on the agent listener.

## Error codes

| Status | Code | Meaning |
|---|---|---|
| 403 | `ENROLLMENT_REJECTED` | The code is unknown, used or expired; or the join token is unknown, expired, revoked or exhausted |
| 400 | `TOKEN_INVALID` | The value sent to `POST /agent/v1/join` does not have the form of a join token |
| 400 | `LABEL_INVALID`, `EXPIRY_INVALID`, `MAX_USES_INVALID` | Join token creation: field missing or out of bounds |
| 409 | `TOO_MANY_JOIN_TOKENS` | The site already has 20 usable join tokens |
| 409 | `SITE_NOT_VERIFIED` | No code or join token is issued for an unverified site |
| 404 | `JOIN_TOKEN_UNKNOWN` | Revocation of a token that does not belong to the site |
| 403 | `REAUTH_REQUIRED` | Join token creation with a session that was not confirmed recently |
| 400 | `CSR_INVALID` | The certificate signing request is invalid. The code is not spent |
| 401 | `AGENT_CERTIFICATE_REQUIRED` | No client certificate |
| 403 | `AGENT_CERTIFICATE_REJECTED` | The certificate is revoked, expired or unknown |
| 429 | `ENROLL_RATE_LIMITED` | Too many enrollment or join attempts from the same address, or too many join attempts on one token |

## Policy synchronisation

On every link round (`AGENT_LINK_INTERVAL`, default 15 seconds) an enrolled agent first reports its status, then reports the version it is running with `POST /agent/v1/policy/sync` and receives the bundle assigned to it. The bundle is applied only if it passes verification; the details are in [policy.md](policy.md).

| Environment variable | Meaning |
|---|---|
| `AGENT_LINK_INTERVAL` | Link round interval. Between 500 ms and 10 minutes. |
| `AGENT_BOOTSTRAP=off` | Managed mode. The agent starts without a bootstrap bundle and returns `503` until a policy arrives. |
| `AGENT_ORIGIN_URL`, `AGENT_ORIGIN_SERVER_NAME` | Local origin address, required in managed mode. A bundle cannot change the origin. |
| `AGENT_STATE_DIR` | Directory where the identity, the last verified bundle and the sequence number are stored. It must be a persistent volume. |
| `AGENT_HEALTH_PATH` | Path of the container health check. In managed mode `/healthz` is used for liveness while waiting for a policy. |

If the agent is re-enrolled to another site, the previous site's bundle is dropped and the first bundle of the new site is awaited.
