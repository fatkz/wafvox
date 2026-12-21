# Architecture

This document describes the running structure. It is updated at every stage.

## Components (as of stage 12)

| Component | Source | Role |
|---|---|---|
| setup | `cmd/setup` | Generates the local root certificate, service certificates and random secrets, and distributes them per consumer |
| control | `cmd/control` | Management service. Account, organisation, team, site, agent enrolment, event and export API (8443), agent listener (8444), `migrate`, `setup-link` and `staff` commands |
| shop | `cmd/shop` | Sample shop. `GET /search`, `POST /echo`, a request counter open only to the test identity |
| postgres | PostgreSQL 18.7 | Control data |
| redis | Valkey 9.2.2 | Shared local state (password protected, AOF on, `noeviction`) |
| agent | `cmd/agent` | TLS-terminating Go reverse proxy. Verifies the signed policy bundle, makes the decision in the same process, forwards the permitted request to the origin |
| agent2 | `cmd/agent` | Second agent in the pool, publishes no port |
| nginx | NGINX 1.30.9 | TLS entry, routes to the agent pool over mutual TLS, has no path to the origin |
| apache | Apache HTTP Server 2.4.72 | TLS entry, mutual TLS to the agent pool with `mod_proxy_balancer`, has no path to the origin |
| adapter | `cmd/adapter` | Sample server adapter. Asks the agent's decision service on every request, applies the action, reports the outcome |
| loadgen | `cmd/loadgen` | Open-model, fixed-arrival-rate local load generator and report producer |
| worker | `cmd/worker` | Holds the provider credential vault and the egress allow-list, executes the external action queue, serves the pull-list feed. Provider writes are off unless `WORKER_LIVE_WRITES=1` |
| aisim | `tests/cmd/aisim` | Test stack only. Stands in for the model provider on an internal network: the two provider endpoints, failure and usage knobs, a record of what it received |
| web | `web/` | Next.js panel. Serves the sign-in, firewall integration and restriction pages and forwards `/api/*` and `/management/*` to the control plane |

## Networks

| Network | Type | Members |
|---|---|---|
| edge | Normal bridge | control (panel and management API 8443), nginx, apache, adapter (published ports only on 127.0.0.1) |
| origin | internal + isolated | shop, agent, test container |
| data | internal + isolated | postgres, control, migrate, test container |
| state | internal + isolated | redis, agents (decision replay, decision record, outcome queue, actions, upload job records), test container |
| ctl | internal + isolated | control (agent listener 8444), agents, test container |
| mesh | internal + isolated, fixed subnet | nginx, apache and agents (proxy listener 8444). Agent addresses are fixed |
| agent_edge | externally reachable | only the published port of the agent at the direct entry |
| cdn | internal + isolated, fixed subnet | nginx, apache and the test container. Trusted range for the verified intermediate proxy scenario |
| model | internal + isolated, test stack only | control, the provider simulator and the test container. Inside it the provider host name resolves to the simulator |

`internal` networks cut outbound access. The `com.docker.network.bridge.gateway_mode_ipv4=isolated` option prevents the Docker host from getting an address on the bridge, so container addresses cannot be reached from the host's network namespace either. This option requires Docker Engine 28.0 or later; Docker Engine 27.5.1 rejects it with `unknown gateway mode isolated` (`docs/platforms.md`). When only `internal: true` is used, access from the host namespace stays open; this was verified by experiment on 18 December 2026.

## Secrets and certificates

- All secrets are kept in the Docker volume named `secrets`. Only the public root certificate is exported to the host, as `.local/pki/ca.crt`.
- The `_master` directory is readable only by root. Every consumer has its own directory; the directory is 0500, the files 0400, and the owner is that service's user id.
- Services mount only their own subdirectories read-only (Compose `volume.subpath`). No secret is carried in environment variables.
- When `setup generate` runs again it does not change existing values. A service certificate is renewed only when less than 30 days remain before it expires or when the name list changes.
- The sample shop requires mutual TLS and accepts only the `agent` and `tester` identities. The counter endpoints are open only to the `tester` identity on a separate listener (9443) and do not start without `SHOP_TEST_HOOKS=1`.

## Database roles and migrations

- `postgres` is used only during installation, for role and schema preparation.
- `waf_owner` owns the schema and applies the migrations. `waf_app` is the runtime role; it is not a superuser, cannot bypass RLS and cannot change the schema.
- Migrations are `migrations/NNNN_name.sql` files and are embedded in the binary. Every migration is applied in a single transaction and is written to the `waf.schema_migrations` table with its SHA-256 digest. If the digest of an applied migration has changed or the database contains a newer migration, the operation stops.

## Agent and decision path

The agent opens five listeners. The data listener (8443, TLS 1.2 and later, HTTP/1.1 and HTTP/2) receives client traffic. The proxy listener (8444) accepts only the authenticated NGINX and Apache entries. The decision service listener (8445) serves the `api/decision-v1.yaml` contract, reads the identity from the client certificate and separates decision and management permissions. The management listener (9444) requires mutual TLS and serves the decision record, the outcome queue and the metrics only to the `control` and `tester` identities. The health listener is reachable only from inside the container and is not ready when there is no verified policy.

Order per request

1. A time-ordered 26-character id with the `req_` prefix is generated. The id and the forwarding headers sent by the client are not used.
2. If the domain is not in the site list of the active policy, 421 is returned and the origin is not contacted.
3. The decision engine runs (`internal/engine`). The raw path and the raw query are read through `RequestURI`.
4. For a `block` decision the agent produces the response. A validation rejection carries the field and the reason code; a security and policy rejection carries only a generic error and the request id.
5. For an `allow` decision the request is forwarded with `httputil.ReverseProxy` `Rewrite` to the fixed origin in the policy. Hop-by-hop headers, the `Forwarded` family written by the client, `X-Request-Id`, `X-Real-Ip`, `X-Waf-*` are removed; `X-Forwarded-For/Host/Proto` are rewritten from socket information. The raw path and query bytes are not changed.
6. The decision and the action actually applied are recorded in separate fields (`applied` = allow, block or failed; on an upload route also queued or unavailable). An origin error does not change the decision; it is applied as 502 or 504.

Decision engine order

1. Path check. A path containing a dot segment, a double slash, percent-encoding, a backslash, a semicolon, a control character or a non-ASCII raw byte receives 400 with `PATH_MALFORMED`.
2. Route matching. Method and path match exactly. An undefined path receives 403 with `ROUTE_UNKNOWN`, an undefined method of a defined path with `METHOD_NOT_ALLOWED`.
3. Query parsing. It is split on `&`, `+` counts as a space, percent-encoding is decoded strictly. Broken encoding, invalid UTF-8, NUL, a raw semicolon, an empty name and a limit overrun receive 400 with `QUERY_MALFORMED`. A request that cannot be parsed is neither scanned nor forwarded.
4. Typed constraints. Every constraint in the schema is a precompiled CEL program (required, single, type, range, length, control character, pattern, allowed value). The forbidden content class `html_tag` is a security rule.
5. Rule set. Coraza 3.8.2 and OWASP CRS 4.25.0; the paranoia level and the threshold are written in the bundle. The scan is performed even if typed validation fails, so adding a validation error does not escape the security count.
6. Result. A security finding takes precedence over a validation finding. A request produces a single decision. In observe mode `action=allow`, `would_action=block` and no status code is assigned.

Policy bundle

- The bundle's JSON body is signed with ed25519. The signature is over the `waf-policy-bundle-v1` domain tag and the body. The envelope carries the key id.
- The agent verifies the signature, the format, unknown fields, the rule set version and the scope (tenant, environment, site). If any of them does not hold, it does not run and does not become ready.
- The signing key is distributed only to the management service, the verification key to the agent.
- A rule exception is limited by route, field, rule id and an optional end time, and a justification is mandatory. In the initial bundle 932250 and 932260 are excepted for `query.q`.

Metrics

- Agent counters are unsampled. Durations are fixed-bound, mergeable histograms (`waf_engine_duration_seconds`, `waf_overhead_duration_seconds`, `waf_upstream_duration_seconds`, `waf_request_duration_seconds`). Labels contain no request id, address, route value or session.
- Overhead = total duration − origin wait duration. Percentiles are computed from the histogram difference; the difference of end-to-end percentiles is not taken.

## Policy pipeline

```mermaid
flowchart LR
  editor[Panel or API] --> draft[Draft]
  text[Turkish text] --> nl[internal/nldraft] --> draft
  spec[OpenAPI document] --> oa[internal/openapi] --> draft
  draft --> compile[Compile and sign]
  compile --> versions[(policy_versions)]
  versions --> sync[POST /agent/v1/policy/sync]
  sync --> verify[Signature, scope, sequence, compilation]
  verify --> swap[Atomic swap]
  verify --> keep[Rejection: running version is kept]
```

- The management service compiles the draft with the same `internal/engine` compiler as the agent and signs it with the same `internal/policy`. The preview uses the same `Snapshot.Decide` call, so there is no second implementation between the preview and the real decision.
- On the agent side `internal/policysync` applies the assignment, and `internal/gateway` keeps the active and the shadow snapshot in separate atomic pointers. It reads the pointer once at the start of every request.
- The `labagent` service in the test stack is the third agent, running in managed mode, and is defined only in the test layer (`deploy/compose/test.yml`). The demo agents continue to run with the bootstrap bundle.

Details: [policy.md](policy.md).

## Session, counter and restriction

```mermaid
flowchart LR
  req[Request] --> sess[Session token verification]
  sess --> route[Route lookup]
  route --> table{Active restriction table}
  table -- matched --> deny[403 active_restriction]
  table -- not matched --> decide[Policy and rule set]
  decide -- security rejection --> report[Report]
  report --> script[(State store: single atomic script)]
  script --> created[Restriction, event, job]
  created -. publish .-> table
```

- `internal/session`: signed session token, pseudonym, cookie and cache rules, revocation list.
- `internal/enforce`: counter engine, memory and state store implementations, the restriction table on the request path.
- `internal/guard`: trust conditions (protected addresses, abuse flags, automation), metrics and operator endpoints. The gateway and the decision service see only the `internal/offence` interface.

Details: [sessions-and-enforcement.md](sessions-and-enforcement.md).


## File and response inspection

```mermaid
flowchart LR
  req[Multipart request] --> parse[Engine: strict parsing and cheap file checks]
  parse -- refused --> answer[400, 413, 415]
  parse -- small body --> worker[Image worker process]
  parse -- large body --> hold[(Quarantine directory)]
  hold --> accepted[202 and job id]
  hold --> worker
  worker -- refused --> refuse[422 or 403, or job rejected]
  worker -- re-encoded files --> rebuild[Rebuilt multipart body]
  rebuild --> origin[Origin]
  origin --> reply[Response inspection]
  reply -- declared fields only --> client[Client]
  reply -- undeclared field --> withheld[502 response_withheld]
```

- `internal/engine` parses a `multipart` body, applies the cheap file checks and hands the accepted parts to the gateway together with the decision. `internal/policy` defines and validates the `files`, `upload` and `response` fields.
- `internal/imagecheck` decodes and re-encodes JPEG and PNG. Decoding runs only inside a child process: `internal/sandbox` starts the agent binary as `agent imagework` with an empty environment, a timeout and CPU and memory limits, and verifies the answer of the child before it is used.
- `internal/quarantine` keeps held uploads in a private directory under the agent's state directory and their job records in the state store, or in memory when there is no state store. The file stays on the agent that received it; any agent of the site can answer the status query.
- `internal/gateway` connects the parts. `upload.go` runs the deep check in line or queues the job, rebuilds the body, serves `/.well-known/waf/uploads/{job_id}` and runs the background workers. `response.go` buffers the origin response in the `ModifyResponse` step of the reverse proxy, checks it with the snapshot that decided the request, and either forwards it or returns an error that the proxy error handler turns into the `502` answer.
- A withheld response and an unavailable image worker are not reported to enforcement. A security finding in a file is reported like any other security rejection; for a held upload this happens when the job finishes.

Details: [file-and-response-inspection.md](file-and-response-inspection.md).

## External firewall connectors

```mermaid
flowchart LR
  panel[Panel] --> control[Control plane]
  control -- queued commands --> agent[Agent]
  agent -- long poll, mTLS --> control
  agent -- plans, registry --> store[(State store)]
  worker[Worker] -- leases, results --> store
  worker -- allow-listed HTTPS --> provider[Provider API]
  device[Pull device] -- authenticated list fetch --> worker
  vault[(Local vault)] --- worker
```

- The control plane stores connector versions with secret references, previews, approvals and audit rows. It queues commands; agents fetch them over their enrolment certificate.
- The agent keeps the active connector registry and plans one child action per connector for an address restriction. It applies the local restriction first and never calls a provider.
- The worker resolves references from its vault, opens the provider client for the connector version, and executes add, verify and remove jobs one provider account at a time. A ledger per connector and address makes every membership single-owner across workers and restarts.
- Networks: `worker_edge` is the worker's outbound network; `panel` is an internal network between the panel and the control plane. Workers share no network with the panel or the control plane. In the test overlay `sim` connects the lab workers to the local protocol servers.
- Details: `docs/waf-connectors.md`, per provider `docs/providers/`.

## Background review

```mermaid
flowchart LR
  request[Request] --> gateway[Gateway decides locally]
  gateway -- after the answer, sampled --> sampler[Sampler on the agent]
  sampler -- bounded masked sample, mTLS --> intake[Control plane intake]
  intake --> queue[(Review queue)]
  queue --> worker[Review worker]
  worker -- local provider --> local[Deterministic provider]
  worker -- consent, cap, allow-listed host --> provider[Decision model]
  worker --> advice[Recommendations]
  advice -- approved by a person --> draft[Policy draft]
```

- The gateway decides every request with local rules first. Only afterwards, and only when the control plane has switched sampling on for the organisation, a request may be offered to the sampler. The sampler never blocks: it has a bounded queue, a per-minute limit and drop counters.
- A sample carries the outline of the request and a masked excerpt of one field that the policy offers with `review`. Values of other parameters, headers, cookies, addresses and file bytes never leave the agent (K-064, K-066).
- The control plane validates and masks every sample again, stores it per organisation under row-level security, and reviews it with the organisation's provider. The external provider is called only with both consents, a privacy confirmation and a cap above zero; cost is taken from the usage the provider reports.
- A model answer never reaches an agent. Recommendations are advice; approving one edits the policy draft through the draft editor and nothing else (K-069).
- Provider failures change the connection state shown to the organisation and stop calls; they never change how requests are decided.
- Details: `docs/ai-review.md`, provider contract `docs/celeris-integration.md`, evaluation `docs/ai-evaluation.md`.

## Usage ledger and alerts

Details: `docs/usage-and-alerts.md`.

```mermaid
flowchart LR
  request[Request path] -->|increment only| meter[Minute counters in memory]
  meter -->|closed minute| spool[Bounded spool on disk]
  spool -->|POST /agent/v1/usage, epoch and sequence| intake[Ledger intake per organisation]
  request -->|refusal or observation record, bounded queue| events[Event intake]
  intake --> ledger[(usage ledger)]
  events --> records[(refusal records)]
  ledger --> reconcile[Reconciliation]
  records --> reconcile
  ledger --> signals[Signals]
  signals --> alerts[Alert evaluation]
  fleet[Agent heartbeats and certificates] --> alerts
  alerts --> queue[(Delivery queue with leases)]
  queue --> panel[Panel]
  queue --> mail[Local mail queue]
  queue --> hook[Signed webhook]
```

* `internal/usage` (agent) owns counters, histograms, the spool and the bounded event queue. `internal/usagewire` is the wire contract shared by the agent and the ledger. `internal/control/usage` owns the ledger, reconciliation, traffic figures, retention and signals. `internal/control/alerts` owns rules, alert state, the delivery queue, mail and webhook delivery.
* The request path never calls the control plane. A control plane outage costs no request; counters keep running and the spool is drained afterwards.
* Every ledger and alert table is closed per organisation with row level security; intake budgets are per organisation.
* The development stack adds a receiver simulator on its own closed network `hooks`; it is not part of an installation.

