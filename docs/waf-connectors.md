# External firewall connectors, the task queue and the worker

This document explains how a local restriction is carried to a customer's edge firewall, how the product knows whether that really happened, and how the entry is taken back. Provider-specific details live in `docs/providers/<provider>.md`; the operator API is in `docs/management-api.md`; the panel flow is in `docs/panel-integrations.md`.

## Components and trust boundaries

| Component | Holds | Never holds |
|---|---|---|
| Control plane (`cmd/control`) | connector versions with **references** to secrets (`agent://secret/<name>`), previews, approvals, audit | provider credentials, provider answers that carry credentials |
| Agent (`cmd/agent`) | the active connector registry (settings and references), local restrictions, the plan of external actions | provider credentials; it never opens a provider connection |
| Worker (`cmd/worker`) | the credential vault, the egress allow-list, provider endpoints, the only code that calls providers | policy bundles, session keys, panel sessions |

The worker is a separate process in the customer's network. The agent and the worker meet only in the shared state store (Valkey): the agent writes plans, the worker leases and executes them, and both read the same action records.

The control plane cannot open a connection to an agent. Agents long-poll `POST /agent/v1/commands/sync` over mTLS and receive operator commands (`connector.put`, `connector.remove`, `connector.test`, `restriction.preview`, `restriction.apply`, `restriction.get`, `restriction.revoke`, `enforcement.halt`, `enforcement.resume`, `enforcement.stats`). Commands expire, are answered once and are audited by the control plane. These agent routes are not served on the browser listener.

## From a restriction to a provider entry

1. A local address restriction starts (by the enforcement counters of stage 08, or by an approved operator request). The local decision is applied first and does not wait for any provider.
2. For every selected connector one child action is planned with the parent restriction id, the connector version, the provider account (the serialisation lane), the scope digest and the **original** `expires_at`. Planning is idempotent per parent and connector.
3. A worker leases the lane of that provider account. Only one write is in flight per account; removals are served before verifications, verifications before new adds.
4. The connector reads the current membership before it writes. An entry that already exists and is not provably ours is treated as the customer's: the action is confirmed as covered, flagged `foreign`, and the entry is never removed by the product.
5. After an accepted write the action is `submitted`. It becomes `confirmed` only when membership is read back (`membership_checked`). Acceptance (`accepted`) and a published list (`feed_published`) are separate, weaker evidence levels and are shown as such.
6. At `expires_at`, on revoke, or when the last reason for the membership ends, the owned entry is removed and the removal is read back (`removal_checked`).

### States and evidence

| State | Meaning |
|---|---|
| `pending` | planned, not yet accepted by the provider (also while waiting for a retry, a paused connector or an emergency stop) |
| `submitted` | the provider accepted a write or a list was published; membership is not proven yet |
| `confirmed` | membership was read back, or an existing customer entry already covers the address |
| `revoking` | removal requested |
| `revoked` | ended by an operator with a reason |
| `expired` | ended by time |
| `failed` | refused for good (unsupported scope, rejected request, wrong address family, quota) |

| Evidence | Produced by |
|---|---|
| `none` | nothing accepted yet |
| `accepted` | provider accepted the request, asynchronous operation open, or a webhook was delivered |
| `feed_published` | a pull list was published; the device has not fetched it |
| `membership_checked` | the entry was read back from the provider, or the device fetched the list version that contains it |
| `removal_checked` | absence was read back |

A webhook acceptance never becomes `confirmed`. A device download is not proof of enforcement on the device; the provider documents say what each level means for that product.

### Retries and time

- `expires_at` never changes after planning. A job that becomes runnable after its end time is not applied.
- Temporary failures, conflicts and 5xx answers are retried with growing, jittered delays up to 60 seconds. `429` waits for `Retry-After` and holds the whole connector queue for that time.
- A lost answer is never repeated blindly: the next step reads the provider state and continues from what it finds.
- Authorisation failures pause the connector and raise `CONNECTOR_AUTH_FAILED`; there is no retry storm. The connector resumes when the operator re-tests the active version successfully or activates it again.
- Removals are never dropped because the add window ended. A removal that is still not verified after the end time raises `REMOVAL_OVERDUE` (critical); the alert stays open until absence is read back.
- Two workers may run for the same tenant and environment. Leases carry a fencing token, so a membership has exactly one owner even across restarts.

### Reconciliation

On start and every five minutes each worker compares the ledger with the provider state for live connectors:

- a verified, owned entry that disappeared remotely is added again once;
- an owned entry whose action is finished is removed;
- an entry that is still in flight (open operation, unverified add, live lease) is left alone and counted as `InFlight`;
- an entry the product cannot attribute is never removed; `RECONCILE_UNCLEAR` is raised instead.

## Scope and automation rules

- A connector is bound to one host, method and path. The connection test proves whether the customer's rule is limited to exactly that route.
- Before every add on a route-capable provider the worker re-checks that proof (cached for `WORKER_SCOPE_RECHECK`, 60 seconds by default). If the rule drifted, the add fails with `SCOPE_NOT_PROVEN`; existing entries are still tracked and removed.
- Route violations create external actions only for connectors that have automation enabled, can prove the route scope, and do not list the address as an exception. `max_new_per_minute` caps new actions per connector.
- Network-wide products (pull feeds, IP-wide bouncers, runtime ACLs without a provable route) are never used by automation. They can be activated in live mode only by the organisation owner with an explicit acknowledgement, and every restriction that targets them needs a second confirmation by the owner.
- Protected ranges (private, loopback, link-local, carrier NAT, configured proxy and management addresses) are refused for manual and automatic restrictions alike.

## Emergency stop

`POST /management/v1/enforcement/halt` with level `adds` stops new external writes; removals continue. Level `all` also stops removals. `resume` continues from the queue. Both are step-up protected, need a reason and are audited. Local restrictions are not affected by either level.

## What to do when a removal is overdue

1. Open the restriction in the panel; the target shows `overdue`, the last error code and the attempt count.
2. Check the provider's own console for the entry reference shown as `remote_ref`.
3. If the credential was rotated, update the secret in the worker vault, test the connector and wait for the alert to close.
4. If the provider is unavailable, leave the alert open; the worker keeps trying. Remove the entry by hand in the provider console only if waiting is not acceptable, then let the next reconciliation read the absence.
5. Never delete the whole list or group. The product only ever removes its own entry.

## Worker configuration

| Variable | Meaning | Default |
|---|---|---|
| `WORKER_TENANT`, `WORKER_ENVIRONMENT` | scope the worker serves (must match the agent labels) | required |
| `WORKER_REDIS_ADDR` | shared state store | required |
| `WORKER_VAULT_DIR` | directory of secret files, one file per reference name, not group or world writable | `/run/secrets/waf/vault` |
| `WORKER_LIVE_WRITES` | `1` enables provider writes; anything else keeps the worker in preview and read-only test mode | off |
| `WORKER_EGRESS_ALLOW` | comma separated `host` or `host:port` list the worker may connect to | empty (nothing allowed) |
| `WORKER_ALLOW_PRIVATE` | private networks that may be reached (self-hosted products only) | none |
| `WORKER_EXTRA_CA_FILE` | additional trusted root for self-hosted products | none |
| `WORKER_ENDPOINTS`, `WORKER_ENDPOINTS_FILE` | JSON map of connector id or provider to a local endpoint (replica addresses, sockets, local API) | none |
| `WORKER_FEED_URL` | public base address of the list feed served on `WORKER_FEED_LISTEN` | none |
| `WORKER_SCOPE_RECHECK` | how long a passed scope proof is reused | `60s` |
| `WORKER_OWNER` | ownership marker written to providers that support one | `wafvox:<tenant>/<environment>` |

Every provider host the worker must reach has to be on `WORKER_EGRESS_ALLOW`; the provider documents list them. Connections are refused for loopback, link-local, cloud metadata and private addresses unless a private network is explicitly allowed, redirects are not followed, and the address that passed the check is the one that is dialled.

### Metrics (admin listener, mTLS)

`waf_worker_queue_depth`, `waf_worker_pending_adds`, `waf_worker_pending_removals`, `waf_worker_pending_verifications`, `waf_worker_oldest_job_age_seconds`, `waf_worker_overdue_removals`, `waf_worker_paused_connectors`, `waf_worker_halted`, `waf_worker_live_writes`. The agent adds `waf_enforcement_external_actions_planned_total`.

## Verification status

Every provider profile is at **local contract passed**: the real client was exercised against a local protocol server written from the official documentation. No profile has been verified in a customer environment, and none is presented as such in the catalogue (`verified_live: false`).
