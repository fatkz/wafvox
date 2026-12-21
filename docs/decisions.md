# Architecture decisions

Every decision is numbered. Deviations from the specification are marked separately. The source is the original specification.

## K-001 Module name and product name

The Go module path is `wafcore`. File and package names carry no brand. The product name is read only from the `PRODUCT_NAME` environment variable; when the value is empty or unsafe, "WAF Console" is used. The product owner set the name to `wafvox` on 18 December 2026; `.env.example` and the demo installation use `PRODUCT_NAME=wafvox`. The name may be at most 48 characters and may contain letters, digits, spaces, hyphens and dots. The same rule is applied on the Go side (`internal/buildinfo`) and the web side (`web/lib/product.ts`).

## K-002 Pinned versions (checked on 18 December 2026)

| Component | Version | License |
|---|---|---|
| Go | 1.27.5 (golang:1.27.5-trixie) | BSD-3-Clause |
| Node.js | 26.15.1 LTS (alpine 3.25) | MIT |
| Next.js | 16.5.3 | MIT |
| React | 19.3.1 | MIT |
| TypeScript | 6.0.3 | Apache-2.0 |
| Tailwind CSS | 4.3.5 | MIT |
| ESLint | 9.39.5 | MIT |
| PostgreSQL | 18.7 | PostgreSQL |
| Valkey | 9.2.2 | BSD-3-Clause |
| NGINX | 1.30.9 stable | BSD-2-Clause |
| Apache HTTP Server | 2.4.72 | Apache-2.0 |
| Playwright | 1.66.0 | Apache-2.0 |

Images are pinned in `deploy/versions.env` by tag and sha256 digest. Compose files and Dockerfile base images refer only to these variables; the stage 00 test checks this. TypeScript 6.0.3 was chosen instead of TypeScript 7 because the eslint-config-next 16.5.3 and typescript-eslint peer dependency requires `<6.1.0`. ESLint 9.39.5 was chosen instead of ESLint 10 because the eslint-plugin-react, jsx-a11y and import plugins do not yet declare an ESLint 10 peer dependency.

## K-003 Valkey for the Redis protocol

The specification asks for Redis for shared state. The Redis 8 server is licensed under the RSALv2, SSPLv1 and AGPLv3 options. For commercial distribution installed at the customer, Valkey 9.2.2, which is BSD-3-Clause licensed and compatible with the Redis protocol and Lua scripts, is the default server. The client side uses the Redis protocol; the customer can connect their own Redis server. In the documentation and the interface the component is called the "Redis-compatible state store". This is a deliberate deviation from the specification and does not change functionality.

## K-004 Test architecture and gate connection

- `make qa-NN` → `python3 tools/qa/run.py NN`. The runner reads the `tests/stageNN/stage.json` file.
- Python `unittest` tests (prerequisites, unreachability from the host, installation) run on the host. Go unit tests and in-network acceptance tests run in a container with `go test -json`. Web unit tests run with `node --test`, browser tests with Playwright in a container.
- The runner merges all results into a single JUnit file. A build error, an incomplete test and a reachability error become `error`; an assertion failure becomes `failure`. This way the gate's red step accepts only functional failure.
- End-user commands (`make demo`, `make up`, `make smoke`, `make down`) do not require Python. Python is only for the development gate.
- The package list of every stage is explicit. The test of a later stage does not leak into the target of an earlier stage.

## K-005 Development machine and Docker runtime

The specification assumes a Linux development environment. This work is carried out on macOS arm64, with Docker Engine inside a Linux virtual machine (colima, profile `wafvox`, 6 cores, 8 GiB, 40 GiB). The user's existing `default` profile and the images in it were not changed. The Docker Compose and Buildx plugins were installed with Homebrew. Host unreachability tests run from the macOS host, in-network tests from the containers in the virtual machine. Performance measurements are limited by the resources of this virtual machine and are labelled as such in reports.

## K-006 Ban on comment lines

Source code, configuration, script, SQL and Dockerfile files contain no comment lines. `tools/qa/scan.py` checks Go, TypeScript, CSS, Python, shell, YAML, SQL, Makefile and Dockerfile. Go compiler directives, the script shebang and the Dockerfile `syntax` directive are allowed. Behaviour is described under `docs/`.

## K-007 License policy

Permitted licenses are in `tools/qa/license-policy.json` (MIT, Apache-2.0, BSD, ISC, MPL-2.0, PostgreSQL and similar). GPL, AGPL, SSPL, BUSL, Elastic, RSAL and Commons Clause are rejected. Go modules are classified from the license file (`tools/licenses`); npm packages are read from the `package.json` field. The only conditional exception is the optional `@img/sharp-libvips-*` binary of Next.js (LGPL-3.0-or-later). Image optimisation is disabled (`images.unoptimized`), the binary is not modified, and its absence from the runtime image is verified by a test from stage 01 onwards.

## K-008 Secret scanning

`tools/qa/scan.py` searches for private key headers, cloud and payment key formats, JWTs, Bearer values and high-entropy assignments. File names such as `.env`, `*.pem`, `*.key` are forbidden in the repository. Local secrets are generated only under `.local/` and are ignored by git. Tests produce synthetic secrets by concatenating them at run time.

## K-009 Storage and distribution of secrets

Local secrets are not written to the host file system. They are kept in the `secrets` Docker volume and each service mounts only its own subdirectory read-only. This avoids the user id mapping problem on Linux and macOS hosts and minimises secret sharing between services. Only the public root certificate is exported to the host. This choice sets a lower bound of Compose 2.26 and Engine 27.1 (raised to 28.0 by K-119); `scripts/preflight.sh` checks this.

## K-010 Unreachability from the host

Private networks are created with `internal` and `gateway_mode_ipv4=isolated`. In the experiment, a container on a network using only `internal` could be reached from the network namespace of the Docker host; with `isolated` it could not. The tests attempt connections both from the macOS host and from the host network namespace of the virtual machine.

## K-011 Infrastructure separation in the red step

In Go tests, reachability and preparation errors fail with the `INFRA-ERROR` marker through the `Infra` helper in `tests/kit`. The runner writes a failure carrying this marker as a JUnit `error`. The gate therefore does not count a connection error as a valid red. In every stage the skeleton service is brought up first, and the acceptance test fails on a functional assertion.

## K-012 Scope of the license check

On the Go side, the modules that enter the build and the tests are checked (`go list -deps -test ./...`). Indirect entries that appear in the module graph but are not compiled are out of scope because they do not enter the distribution.

## K-013 Use of the real Celeris API (product owner decision, 18 December 2026)

The product owner allowed real Celeris API calls for development, integration testing, evaluation and benchmarking with a total budget of 1 USD. This permission lifts the "do not make paid API calls" restriction in the specification only for Celeris and within this budget. In code a hard limit of 0.90 USD and a persistent spend ledger (`.local/ai/spend.json`) are enforced. The key lives only in `.env` as `CELERIS_API_KEY`, is ignored by git, and is not written to any output. The data sent is synthetic only.

The note asked for the client to be written in Rust. Because the specification defines the services as Go, the preference was put to the product owner and Go was chosen (single toolchain, no additional service). The client is written under `internal/ai` with provider-independent interfaces.

The work is carried out in a separate worktree (`.local/worktrees/ai`, branch `ai-celeris`) without disturbing the main stage order and is wired into the product with stage 11. Panel settings, usage and cost screens are in the scope of stages 11 and 14.

## K-014 Decision order and single decision

A security finding takes precedence over a validation finding, and the rule set scan is performed even if typed validation fails. Rationale: an attacker must not be able to escape the security count by adding an invalid field to the request. Exception: a query or path that cannot be parsed is not scanned, receives a validation rejection and does not enter the counter, because it cannot be reliably attributed to fields and never reaches the origin anyway.

CRS severity mapping: CRITICAL → HIGH, ERROR → MEDIUM, WARNING and NOTICE → LOW. The `CRITICAL` level is reserved only for explicitly assigned rules. The family name comes from the CRS `attack-*` tag; the reason code becomes `SECURITY_<FAMILY>`.

## K-015 Path and query strictness

A route path consists only of `[A-Za-z0-9._~-]` segments. Percent-encoding in the request path is rejected entirely for now; when path parameters arrive with stage 07, strict decoding will be enabled only in the parameter segment. A raw `;` in the query is rejected because its separator meaning differs between parsers. Raw bytes are forwarded to the origin unchanged.

## K-016 Use of CEL

Every constraint in the typed schema is translated from a controlled intermediate form into a CEL expression, passes type checking and cost estimation (upper limit 1,000,000 units) and is compiled once when the bundle is loaded. User rules are compiled in the same environment. Literal texts are encoded with `strconv.Quote`. Cost tracking is not enabled at run time; because input sizes are bounded during parsing, the compile-time estimate gives the upper bound.

## K-017 Performance observation and open improvement

In a warm single-core measurement, a full CRS scan takes about 0.24 ms and 2,500 memory allocations per request (typed constraints about 1 µs). Coraza's `SecRxPreFilter On` directive was enabled (16 percent gain, the result does not change). GOGC and GOMEMLIMIT experiments produced no difference and were not added.

In the local virtual machine, at 250 requests/s the in-agent overhead was measured at p95 ≈ 2.0 ms and p99 ≈ 2.5 ms, which does not meet the target. At 1,000 and 2,000 requests/s, p95 ≈ 0.40 ms and p99 ≈ 0.75–0.83 ms were measured. The rise at the low rate is consistent with virtual CPUs staying cold under sparse load. These results are short profiles in which the load generator, the agent and the origin share the same 6-core virtual machine; they are not capacity evidence.

Open improvement candidate: a fast path that skips the scan for values that can be proven unable to match the rule set. Because it requires exact modelling of the transformations (especially `utf8toUnicode`, `urlDecodeUni`) and the word-based rules, it was not added without a proof of correctness.

## K-018 Trusted proxy and client address

The agent has two data listeners. The direct listener (8443) takes the client address from the socket and ignores forwarding headers. The proxy listener (8444) requires mutual TLS and accepts only the certificate names in `AGENT_TRUSTED_PROXIES`. On this listener the client address is taken from the single-valued `X-Forwarded-For` header written by the proxy. If the value is not a single valid IP, the source becomes `unverified`, the address stays empty and no address is forwarded to the origin. The trust decision is based on the verified proxy identity, not on an address range. The CDN chain in front of the proxy is resolved in the proxy's own `realip` or `mod_remoteip` setting, with a range whose ownership is verified.

## K-019 Body inspection

On a route with a body definition, the agent buffers the body in memory up to the route limit, sends no bytes to the origin before inspection finishes, and forwards the permitted body with the same bytes and with `Content-Length`. If the declared size exceeds the limit, 413 is returned without reading the body. On a route without a body definition, a request carrying a body receives 400. JSON is parsed strictly: the root must be an object; a duplicate key, invalid UTF-8, nesting deeper than 32 levels and trailing data are rejected; a non-integer number is not accepted for an integer field. A body carrying `Content-Encoding` receives 415. Structural body errors are not scanned and do not enter the counter; scanning is performed for field-level validation errors.

The inspected body limit is 64 KiB (the custom API limit in the contract). Files go through a separate pipeline in stage 10.

## K-020 Remote repository and CI trigger

The source is pushed to a private GitHub repository (`wafvox`). The CI workflow runs not on every push but on pull requests and when triggered manually. Rationale: the workflow builds the whole stack and runs the stage tests, and in a private repository every push spends paid runner minutes. The same check runs locally with `make verify`. To run on push, `push` is added to the `on` section in `.github/workflows/ci.yml`.

## K-021 Agent pool addresses

In the Compose deployment the `mesh` network uses a fixed subnet (`MESH_SUBNET`, default 172.31.251.0/24). Agents get fixed addresses on this network (`AGENT_MESH_ADDRESS`, `AGENT2_MESH_ADDRESS`); other containers get addresses from the `MESH_DYNAMIC_RANGE` range. NGINX and Apache share only the `mesh` network with the agents, so the agent name always resolves to the same address. The agent at the direct entry uses the separate `agent_edge` network for its published port.

So that one-off commands (such as `sh scripts/compose.sh run --rm --no-deps agent check`) do not collide with the address of the running agent, `scripts/compose.sh` sets these two variables to empty in the `run` subcommand and the temporary container gets a dynamic address. Anyone calling `docker compose run agent …` without the wrapper must set the same variables to empty.

The NGINX and Apache services also carry the two agent names as static host entries (`AGENT_POOL_ADDRESS`, `AGENT2_POOL_ADDRESS`, same defaults as the fixed agent addresses). Container names stop resolving while a container is stopped, and an Apache worker process that has not resolved a pool member yet answers 500 instead of the documented 503 when the lookup fails; NGINX refuses to start or reload. With static entries a stopped agent pool is always a refused connection, so both entries keep answering 503 with the unavailable body. Whoever overrides the agent addresses must override the pool addresses with the same values.

Rationale: both servers resolve the pool names once at startup. Docker may change the address on restart. Continuous DNS resolution (NGINX `resolve`, Apache `addressttl`) was tried, but because the name could not be resolved while the agents were down, Apache produced 500 instead of 503 and the configuration became dependent on Docker's internal DNS address. In a Kubernetes deployment the Service address fulfils the same role.

## K-022 Rejected body behind a proxy

On the trusted proxy listener, the agent reads and discards at most 1 MiB + 64 KiB of the remaining body of a request it rejects, then writes the response. On the direct listener the body is not read (K-091 adds the case of a client that asks to close). Rationale: the Go server reads at most 256 KiB after the response and closes the connection. If the proxy is still sending the body at that moment it gets a write error and may return 502 to the client instead of the agent's decision. Because the entries limit the body to 1 MiB, the discarded data is bounded and is not buffered in memory.

## K-023 Connection after 400 in Apache

The Apache core closes the HTTP/1.1 connection with `Connection: close` after 400, 408, 411, 413, 414, 500, 501 and 503 responses, and this cannot be changed by a setting. Because the agent's validation rejection is 400, in the Apache profile the client opens a new connection after this response. The decision for the next request is not affected; HTTP/2 streams are independent. Instead of changing the status code, the difference was documented and is tested in the matrix as the expected behaviour per entry.

## K-024 The decision service uses the in-process engine

`POST /v1/decide` converts the incoming fields into a raw request (query pairs are re-encoded, the JSON body is passed as bytes) and calls the same `Snapshot.Decide` function as the in-process path. No separate decision path was written. Rationale: the two paths choosing the same action for the same input is an acceptance condition, and a single code path ensures this structurally. Because the contract carries no headers, CRS header rules see no input on the HTTP path.

## K-025 Decision replay and records in the shared state store

The replay record, the decision record, the outcome queue and the actions are kept in Valkey; every write is atomic in a single Lua script. Rationale: the adapter connects to an agent pool and a replay may land on another agent. If the store cannot be reached, the service produces no decision and returns 503, because the replay and 409 guarantee cannot be given. The agent's direct data path does not depend on the store. A write to the outcome queue returns 202 once it is committed to disk with `WAITAOF`. The queue is limited to 1,000,000 records; when it is full the oldest record is not deleted, and the new delivery receives 503.

## K-026 Optional client certificate in the decision service

The decision listener does not require a certificate in the handshake; if there is a verified certificate it reads the identity from it. Rationale: the contract defines 401 for a call without a certificate and 403 for an unauthorised identity, and these responses must be given at the HTTP level. The management and proxy listeners continue to reject in the handshake.

## K-027 Local actions are recorded without applying enforcement

In stage 05, `provider: local` actions are record and lifecycle only (`pending`, `revoking`, `revoked`, `expired`). Because they do not affect traffic, they do not move to the `confirmed` state or the `enforcement_checked` level. Rationale: the enforcement keys (session, address, scope, duration) are defined by the eighteen counter cases in stage 08. An enforcement applied now could contradict that definition, and showing a state that did not happen as confirmed would be misleading.

## K-028 Tenant isolation is enforced in the database

The management service connects with the `waf_app` role (not the table owner, no `BYPASSRLS`). Row-level security is enabled on every table that belongs to an organisation, and the organisation context is given inside the transaction with `set_config(..., true)` and is cleared automatically when the transaction ends. Pre-login and cross-organisation operations are performed with narrowly scoped `SECURITY DEFINER` functions. Rationale: a condition forgotten in an application query cannot return another organisation's row. Every function involving time takes the time as a parameter, so expiry behaviours are tested in the real database with an artificial clock.

## K-029 Agent identities from a separate certificate authority

Agent certificates are signed by the management service with a separate authority set up only for this purpose. The root of the local service certificates does not count as an agent identity on the agent listener. The certificate is valid for 30 days, the subject is the agent id, and the name and extensions in the request are ignored. Revocation takes effect immediately by looking up the serial number in the database on every request; no revocation list distribution is needed. When the management connection is lost, the agent continues to protect traffic.

## K-030 First administrator through a single-use link

The installation has no built-in account or shared password. The `control setup-link` command produces a single-use code valid for 30 minutes, writes the code only to its own output and stores its digest in the database. After the first user is created, the command and the endpoint are closed.

## K-031 Demo conveniences behind a separate flag

Enabled when `CONTROL_DEMO=1`: `local_demo` ownership verification for the defined demo domain (still disabled in production environments), automatic opening of the demo site with the first organisation, and self-enrolment of the demo agents with the local certificate. `CONTROL_TEST_HOOKS=1` opens the mailbox reading endpoint only in the test stack and responds only to the test identity over mutual TLS. In the production setting these endpoints return 404 and the local root is not trusted on the agent listener.

## K-032 Verification requires the password

E-mail verification requires, together with the token, the password chosen at registration. Rationale: a person who registers with someone else's address must not end up with an active account carrying their own password because the address owner clicked the link in the mail. An unverified account is deleted after 48 hours.

## K-033 Path templates and percent-encoding

A route path can be a template with `{name}` segments. A fixed path comes before a template; two templates matching the same shape for the same method are rejected at compile time. Percent-encoding in the path is accepted only for non-ASCII, valid UTF-8 bytes. Encoded ASCII (letter, slash, dot, percent), control characters and invisible direction-changing characters become `PATH_MALFORMED`. Rationale: the agent and the application router decoding the same path differently is a bypass door, whereas non-ASCII address segments such as Turkish ones are a legitimate use.

## K-034 Policy sequence is site-specific and one-way

Every version carries a site-specific increasing sequence number, and the number is inside the signed bundle. The agent does not accept another bundle whose number is less than or equal to the highest number it has applied, and it keeps this information on disk. For this reason the management service never assigns a smaller number to any agent: a rollback and a canary cancellation publish a copy of the previous rules re-signed with a new number. Rationale: withdrawing protection by replaying an old, validly signed bundle is prevented, and every change the agents run is visible in the version list and the audit log.

## K-035 The agent applies a bundle after four checks

Order: envelope and signature, scope (organisation, environment, site id identical to the agent's enrolment identity), sequence number, local compilation. If even one fails, the running version does not change, the error code is reported to the management service and the canary cannot be advanced. The verified bundle is written atomically to the state directory and is loaded from there on restart. A version change is a single pointer swap; the old snapshot is kept open for 90 seconds for in-flight requests.

## K-036 Observation is shadow evaluation

The version under observation is loaded in the agent as a second snapshot. The decision comes from the live version; the shadow decision is written only to the record and the metrics. The shadow does not itself read a body that the live version does not read; in that case it produces no decision and counts `SHADOW_BODY_UNAVAILABLE`. Rationale: observation must have no effect on traffic or on the origin.

## K-037 In managed mode the origin is local

With `AGENT_BOOTSTRAP=off` the agent starts without a bootstrap bundle. The origin address comes only from the agent's local configuration; a bundle from the management service cannot change the origin. Until a policy arrives the agent returns `503`. Rationale: even if the control plane is compromised, traffic must not be redirectable to another server.

## K-038 Second approver in production

A version in the production environment cannot be approved by the person who produced it. Approval requires re-authentication. In test environments approval is optional. Internally conflicting states (a production publish without approval, promoting an unconfirmed canary to full rollout, promoting an old version while a newer version has been published) are rejected with `409`.

## K-039 The Turkish draft assistant is rule-based

The assistant recognises a specific set of words and patterns and does not call a model. It rejects in full a sentence containing a single word it does not recognise and shows it in the `unsupported` list; it makes no partial guess. For contradictory statements the first statement holds and the second is reported as `conflict`. Every draft produced passes policy validation.

## K-040 OpenAPI import is local and previewed

Only in-document references are resolved; the package has no network or file access. Imported routes start in `observe` mode. If a parameter is skipped because it is unsupported, undefined parameters are not rejected on that route, so the import does not cut off a legitimate request. Pattern meaning is preserved: an unanchored pattern is wrapped according to the agent's full-match rule.

## K-041 The security session is stateless and signed

The `__Host-wafsid` token carries a 192-bit random id and the creation and last-activity times, and is HMAC-SHA-256 signed with the agent key. The agent verifies it on every request without going to the store. The inactivity period is computed from the last-activity time in the token, and the token is renewed at the earliest once every five minutes. Revocation (logout, renewal) is applied with a time-limited list in the state store and an in-memory copy in the agents. Rationale: not adding a store call to the request path, and several agents being able to verify the same cookie.

## K-042 A session is opened only on a navigation request

The cookie is added to the response to the browser's navigation request (`Sec-Fetch-Mode: navigate` or `Accept: text/html`). On other requests the response headers are not touched. A response with an added cookie is made `private`. Rationale: not changing API and static content responses, not putting a client-specific cookie into a shared cache, and not breaking the "origin headers are preserved" guarantee of earlier stages. Consequence: API clients that carry no cookie are tracked by address only.

## K-043 Counter and threshold are a single atomic operation

Report deduplication, counter increment, threshold evaluation, and event, restriction and job creation are performed in a single script in the state store. Time comes from the agent's clock, not from the store; the durations in the store are only for garbage collection. Rationale: for concurrent reports from two agents, a single restriction, a single end time and a single job per target, as well as testability with an artificial clock.

## K-044 A restriction is applied from memory on the request path

The agent keeps the active restrictions in an immutable table; the table is refreshed by publish and at a two-second interval. A restricted request is rejected immediately after the route is found, before the body is read and before the rule set runs. While the store is unreachable, the restrictions at hand continue to be applied. Rationale: the effect of the restriction check on latency stays at the level of tens of nanoseconds, and a session under attack does not burn CPU.

## K-045 Address restriction is off by default

An address restriction requires automation to be enabled, at least one authorised target, absence from the protected list, and a time-limited abuse flag with a non-shared address declaration recorded by an analyst. Private network and carrier NAT ranges are protected by default. If one of the conditions is missing, only the session restriction is applied or a review is opened. Rationale: not blocking everyone because of one user on a shared network.

## K-046 Manual removal resets the threshold

A baseline time is written for the scope and subject of the removed restriction. For a new restriction only the rejections after this time are counted. Rationale: preventing the same records from producing a restriction again immediately after the removal.

## K-047 In the decision service counting starts with confirmation

Decisions given through the adapter are counted once their application is confirmed with `POST /v1/outcomes`. The counter receives the time, origin, severity and client information from the recorded decision, not from the confirmation. If the counter store is unreachable the confirmation receives `503` and the adapter retries with the same event id.

## K-048 Everything in the repository is English

On the owner's instruction every string, message, test name, test datum, configuration value, file name and document in the repository is English. This replaces the earlier rule that user-facing text and documents are Turkish. The panel keeps Turkish as a selectable locale because the product requires English and Turkish localisation; English is the default and fallback. Turkish text may exist only as data in locale and lexicon resource files (`web/locales/tr.json`, `internal/nldraft/lexicon/tr.json`, the sensitive-name term files of the masker), in `testdata/` sample files that prove Turkish and Unicode input is handled correctly, in the Turkish-input evaluation datasets, and in the unmodified specification attachments. Stage 00 enforces this with a language scanner (`tools/qa/scan.py`): Turkish letters and a list of ASCII-only Turkish words are rejected outside those paths. Spec-defined identifiers stay as they are: the marker `INFRA-ERROR`, the file names `api/decision-v1.yaml` and `tests/fixtures/threshold-scenarios.json`, and the contract example keys.

## K-049 Translated test names and the gate evidence

The quality gate rejects a check when a test recorded at the red step or in the last passing run is missing. Translating subtest names changes test identities, and the gate has no rename path. The recorded identities for stages 00–08 were therefore mapped once, mechanically, with `tools/migrate/english_evidence.py`: a full `quality/gate.py ci 08` run with the translated names is the reference, every recorded identity must have a counterpart under the same parent test at the same nesting depth, and the tool refuses to change anything if a single one is missing. The original evidence files are kept unchanged in `.gate-local/archive-pre-english/` together with the complete old-to-new map. No test was removed, merged, skipped or weakened by the translation; the first gate check after the mapping re-runs every stage and rewrites the baselines itself.

## K-050 Provider credentials live only in a separate worker process

A third process, the worker, runs next to the agent in the customer's network. It alone resolves `agent://secret/<name>` references from a local vault directory, holds the egress allow-list and calls providers. The control plane stores references only and rejects anything that looks like a credential; the agent stores connector settings with references and never opens a provider connection. Agent and worker share only the state store. Rationale: a compromise of the panel, the control database or the request-path process must not disclose a firewall credential.

## K-051 The control plane reaches agents through a pulled command queue

Agents keep a long poll on `POST /agent/v1/commands/sync` over their enrolment certificate. Operator actions that need the agent (connector test and activation, restriction preview, approval, combined view, revoke, emergency stop) are queued as commands with an expiry, executed once and answered in the next poll. No inbound connection to the customer's network is needed, and the agent routes are not served on the browser listener.

## K-052 One lane per provider account, one owner per membership

External actions are stored in the state store and executed by workers that lease the lane of a provider account with a fencing token. One write is in flight per account; removals run before verifications and verifications before adds. A ledger keyed by connector and address records the owner, the remote reference and every action that still needs the entry, so the entry is removed only when the last reason ends, and a second worker or a restarted worker cannot create or delete it twice. `expires_at` is fixed at planning time.

## K-053 Acceptance, publication and membership are different evidence

An action is `confirmed` only after membership is read back from the provider, or after a device fetched the list version that contains the address. An accepted request, an open asynchronous operation, a delivered webhook and a published list are recorded as weaker levels and never shown as confirmed. An entry that already existed and cannot be attributed to the product counts as the customer's: it covers the address, it is never claimed and never removed.

## K-054 Live writes are off by default and the route scope is proven before every add

The worker starts with provider writes disabled; `WORKER_LIVE_WRITES=1` is an explicit operator decision, and outbound hosts must be listed in `WORKER_EGRESS_ALLOW`. A connector version goes live only after a passing connection test. For providers that can bind a rule to a route the worker re-checks the scope proof before adds (cached for 60 seconds); when the customer's rule no longer matches exactly the connector's host, method and path the add fails with `SCOPE_NOT_PROVEN` instead of widening the effect. Existing entries are still tracked and removed.

## K-055 Network-wide products need the owner and two confirmations and are never automated

Products that cannot limit a block to a route (pull feeds for FortiGate and PAN-OS, the custom feed, address-wide bouncers, runtime ACLs without a provable route binding, notification-only and custom targets) are excluded from automation in the agent, independent of their settings. Activating such a connector in live mode requires the `restriction.network_wide` permission, held only by the owner role, and an explicit acknowledgement; every restriction that targets one requires a second explicit confirmation by a holder of that permission. A route violation is never turned into a network-wide block.

## K-056 Operator restrictions use a bound, single-use approval

A preview is computed with zero network access and stored with its content digest, the actor, the organisation, the connector versions and an expiry. Approval needs a fresh sign-in, the approval token shown only to the previewing actor, and an unchanged digest; a connector change, a second use, another actor or an expired preview is refused and a new preview is required. The agent applies the local restriction first and plans one child action per accepted connector.

## K-057 The panel is a separate service in front of the control plane

The Next.js panel runs as its own container and forwards only `/api/*` and `/management/*` to the control plane. The control plane accepts the panel's origin through `CONTROL_ALLOWED_ORIGINS` and reads the client address from `X-Forwarded-For` only when the connection comes from `CONTROL_TRUSTED_PROXIES` (the dedicated panel network), taking the right-most address that is not a trusted proxy.

## K-058 The header mask is `[REDACTED]`

Previews, test reports and stored agent results show credential headers as `[REDACTED]`. The specification example file uses a Turkish mask word; the preview test reads the mask from that example and substitutes it before comparing the rest of the request sequence byte for byte.

## K-059 The product is open source and has no subscriptions

On the owner's instruction the project is open source and carries no paid plans, subscriptions or payment integration. The repository is licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`); the choice of Apache-2.0 is the default taken for a permissive licence with a patent grant that is compatible with every dependency, and it can be changed by the owner before the first release. The dependency policy keeps rejecting licences that are incompatible with it. This replaces the specification's commercial model: stage 13 does not implement billing or a payment sandbox. It delivers no replacement for the commercial model either: by a later owner decision there are no per-organisation usage limits or quotas (K-079); the stage removes the `billing` role and proves that no plan, limit or payment logic exists.


## K-060 Responses are inspected in line, against the policy that decided the request

A route's response policy is enforced by the agent itself, not only through the decision API. The agent buffers a response up to the route's inspection limit before the first byte is sent, checks it with the snapshot that allowed the request, and either forwards it unchanged or replaces it with a generic `502 response_withheld` that carries no origin header or body byte. A response that cannot be inspected (larger than the limit, streamed past the limit, another media type, an unexpected status, a content encoding) follows the route's `unchecked` setting. The default is `forward`, so routes written before this stage keep their behaviour; `hold` is the strict choice for private data. Without a `statuses` list only 2xx responses are inspected. A withheld response is the origin's fault: it is recorded, counted and logged for the owner, never reported to enforcement and never held against the client. Observe mode records the would-be hold and forwards.

## K-061 Uploaded files reach the origin only after being re-encoded in a child process

A multipart route declares its files; the engine parses the body strictly and applies the cheap checks, and the agent then hands every file to a separate child process of its own binary (`agent imagework`) that runs with an empty environment, a timeout, CPU and address-space limits, no usable file descriptors and `no_new_privs`. The child decodes and re-encodes the picture; the agent verifies the answer and rebuilds the multipart body itself, with its own boundary and a generated file name. Only JPEG and PNG are accepted in this stage. When the child cannot run the agent answers 503 and forwards nothing. Antivirus scanning and other formats are not implemented and are listed as open items.

## K-062 A renamed picture is a validation problem; only active content is an attack

Size, pixel, decode, timeout and type-mismatch findings are validation answers with a reason code and a field, and they never lead to a restriction: an honest client that sends an oversized or slow file, or a PNG named `.jpg`, is told what to fix. Two findings are security events with a generic 403: data after the end of the picture or an embedded file signature (`FILE_TRAILING_DATA`), and content that is not a picture and carries script, markup, archive, PDF or executable signatures under a picture name (`FILE_CONTENT_DISGUISED`). The first design classified every type mismatch as an attack; it was changed before release because renamed WebP, GIF and PNG files are common in ordinary use.

## K-063 Large uploads are held in a private quarantine and bound to the requester

A route may set `upload.async_over_bytes`. A body of at least that size is written to a quarantine directory owned by the agent (0700, random file names, purged at start), the client receives `202` with a job id, and the file is processed in the background; the origin is called only after it passed. The job is bound to the session that arrived with the request or, without one, to the verified client address; every other caller and every unknown id receive the same 404. Job records are shared through the state store so any agent of the site can answer a status query, while the file never leaves the agent that received it. Jobs expire after the route's lifetime, expired files are deleted, and an agent restart drops what it held. When the quarantine or the queue is full, or the requester cannot be identified, the upload is processed in line instead of being refused.

## K-064 The AI component sees a bounded view of a request, never the payload

On the owner's instruction the model never reads a whole request or a whole file. It receives the outline of the request (method, route, names, types and sizes of parameters, the verdicts of the deterministic checks) and bounded, masked excerpts of the field under review. A file is represented only by derived facts: the extension of its name, the declared media type, the type derived from its first bytes, its size and, when known, its dimensions. The deterministic pipeline (multipart parser, image re-encoder) still reads every byte; that is not the model. This applies to the background review introduced in stage 11 and to every later use of a model.

## K-065 Review happens after the decision, on the control plane

The model is not on the request path. The agent samples a request only after it has answered it, the control plane reviews the sample in the background, and no model answer is ever sent to an agent. A finished review therefore cannot stop, delay or change a request, and an unreachable, slow or exhausted provider cannot affect protection. The price is that the model can only inform people; it cannot block anything.

## K-066 A field is reviewed only when the policy offers it

A parameter can be sampled only when its policy entry carries `review: true`, which is accepted only for a `string` parameter in the path, query or body with a `purpose` and a name that is not sensitive. Headers can never be offered and the OpenAPI import never offers a field. The organisation's consent switches the feature on; the policy decides which text may be looked at. The agent's masker allows exactly the offered names, so a field that is not offered is refused twice: by the sampler and by the masker.

## K-067 Two consents, a cap per organisation and a ceiling per installation

Draft assistance and traffic review have separate consents and neither enables the other. Switching to the external provider additionally needs an installed key, an explicit acknowledgement, a self-declared privacy confirmation and a monthly cap above zero. Spending is reserved before a call and replaced by the cost computed from the usage the provider returns. The organisation's cap is kept in the database; the installation ceiling (`CONTROL_AI_MONTHLY_CAP_USD`, default zero) is a second layer in a file ledger of the control plane process. Reviews by the local provider and by the simulator cost nothing and are never booked as spending.

## K-068 The provider address is fixed in code

The provider host and paths are constants. There is no setting for a provider URL or an extra certificate authority. The key reaches the control plane only as a file written by the setup step, never through a service environment, like every other secret. The test stack redirects the provider host name to a simulator by a network alias on an internal network and gives the control plane a synthetic key; its setup step is given an empty key, so an operator key from `.env` is never installed in the test stack.

## K-069 A recommendation can only edit the policy draft

Recommendations are computed deterministically from finished reviews. Approving one calls the same draft editor a person uses, raises the rule revision of the changed parameter and writes an audit record. It never creates a version, starts a rollout or touches a running policy; publishing stays a separate step with its own tests and approvals.

## K-070 The Jev adapter exists for the offline benchmark only

`internal/ai/jev` implements the official System One contract for `aieval`. A test fails if any product package imports it. It is off without `TYPESAFE_API_KEY`, and it was not exercised against the live service in this repository.

## K-071 Addresses and long digit runs are masked for every model path

The shared masker replaces e-mail addresses and runs of nine or more digits in addition to credentials, tokens, cookies and network addresses. It is applied on the agent before a sample leaves, on the control plane before a sample is stored or sent, and to the description text of draft assistance. Masking is pattern based and cannot recognise every kind of personal data; that is why fields are offered explicitly and excerpts are bounded.

## K-072 Traffic is counted on the agent without sampling and reaches the ledger at least once

The request path increments in-memory counters per site, route and minute and never waits for a network or disk call. Closed minutes go through a bounded spool on disk to the control plane. Every record carries an epoch and a consecutive sequence number; the ledger key `(organisation, agent, epoch, sequence)` makes a repeated delivery harmless, a contradicting record a visible conflict and a missing record a visible gap. Exactly-once delivery is not claimed; idempotent storage is.

## K-073 A range is reconciled only when it is complete

Reconciliation compares ledger totals, stored refusal records and an origin count supplied by the caller. A range that is still open, has an open gap, an epoch change, a conflict or dropped refusal records is answered as incomplete with its causes, never as matching. Refusal records are a bounded, lossy stream by design; totals never depend on them.

## K-074 One cause, one alert, one notice per cool-down, one recovery notice

Alert sources report findings with a stable key. Findings with the same key merge into the open alert. Notices are queued in the database with leases so several control plane replicas do not send twice, and each notice keeps one idempotency key over all its attempts. Delivery is bounded per receiver host and per organisation, so one slow receiver cannot delay another organisation.

## K-075 Webhook receivers are public HTTPS addresses unless the operator names an exception

Receiver addresses are resolved and checked at creation and again at connection time; loopback, private, link-local and metadata ranges are refused and redirects are not followed. `CONTROL_ALERT_WEBHOOK_ALLOW` is the only exception and is empty by default. The receiver address and the signing secret are stored sealed, because a receiver address often carries a token in its path.

## K-076 Deleting an organisation removes its ledger and alert data at once

Ledger rows, alert rules, alerts, endpoints, the delivery log and refusal disputes are removed in the transaction that marks the organisation deleted. Audit records follow the audit retention rule instead.

## K-077 A disputed refusal is evidence, not a decision

Marking a refusal as wrong stores who disputed which record and why, raises an informational alert and changes nothing else. Policy changes stay with the draft, test and rollout path.

## K-078 Rule exclusions are bound to one declared text field and are evidence based

An exclusion names one rule and one declared field (`query.<name>` or `body.<name>` of type string) with a written reason; nothing wider can be expressed. The starter policy excludes shell word-list rules and the database-name rule for its three free-text fields because the labelled tuning set showed false refusals for ordinary words; only the tuning split was used for this decision and the check split stays untouched for the final measurement. Detection on the same fields by the remaining rules is measured, not assumed.

## K-079 Stage 13 has no subscriptions and no usage limits

By owner decision the product has no commercial layer at all: no plans, prices, invoices, payment provider or billing role (K-059), and also no per-organisation quotas or limit profiles. Stage 13 therefore removes the `billing` role from roles, permissions, schema constraints and the staff command (existing holders become `read_only`, staff holders `support`), and its acceptance tests prove that the role is refused everywhere, that no plan, limit, quota or payment route exists and that an organisation is not capped by any plan. What remains bounded is technical and applies to every organisation alike: request sizes, page sizes, rate limits against abuse, retention bounds, and the monthly spending cap an organisation sets for its own background review (stage 11), which protects against cost and is off by default.


## K-080 Alert store tests run in a scratch database

The delivery queue is claimed, expired and cleaned for the whole installation, and its store tests drive those jobs with a clock set decades ahead. In the database the running control plane uses, that clock expires every other organisation's queued deliveries, and a delivery the live dispatcher writes between two statements of a claim is picked up by the test (seen once as "forty deliveries should be claimed, got 41"). `scripts/stack.sh up` therefore creates a second database, `wafscratch`, on the same server and applies the same migrations to it with the same `migrate` command; the test container names it in `PGDATABASE_SCRATCH` and the alert package switches to it before it connects. No service reads the scratch database, backups do not include it, and every other store test keeps using the database of the running control plane.

## K-081 A stored join token digest is readable only without a tenant context

`waf.join_token_secret` runs with the rights of the schema owner because the join endpoint has no organisation yet when it looks a token up. It answers only when neither an organisation nor an account is set on the session, like the other installation-wide functions; a tenant session receives nothing, also for its own tokens. The platform health view runs under a ten second statement timeout set in its transaction, because it counts across every organisation.

## K-082 A check runs the target stage and the stages its changes reach

By owner decision the gate no longer repeats every earlier stage on every check. `quality/gate.py check N` runs stage N, every earlier stage that has no pass record, and every earlier stage whose inputs changed since its last pass; the others keep their pass record and are listed as carried. A stage's inputs are computed by `tools/qa/affected.py`: the Go dependency closure (including test dependencies) of the packages its suites test, the binaries of the stack services its tests talk to (declared in `stack` in its `stage.json`, all services when undeclared), the shared stack files (Compose files, Dockerfiles, image pins, start scripts), its own test directory, the runner itself, and the extra files its host tests read (declared in `inputs`; stages 00 and 17 use the whole repository). The fingerprint is a SHA-256 over the paths and contents of those files and is stored in the pass record. Pass records are written as each stage passes, so a failure no longer forces a chain of checks: the next check runs the failed stage and whatever else changed. A stage still needs its recorded red run before it can pass, and a stage that runs must still contain every test of its red run and of its previous baseline. `quality/gate.py ci N` still runs every stage, and the CI workflow uses it. The cost is that a dependency missing from a stage's declaration can hide a regression until the next full run; the full run of `ci` before a release covers it. The gate's self-test covers the new behaviour.

## K-083 A check runs only the target stage; the full run is `ci`

The owner replaced K-082's selection: `quality/gate.py check N` runs stage N and every earlier stage that has no pass record (never passed, or its last run failed). Earlier stages with a pass record are carried without running, also when their inputs changed since; the gate prints which carried stages have changed inputs, and `quality/gate.py status` marks them as passed with changed inputs. The input fingerprint of K-082 is still computed and stored with every pass record for that report. Regressions of earlier stages are therefore found by `quality/gate.py ci N`, which runs every stage; the CI workflow runs it on every push, and stage 17 runs it once before delivery. Pass records of stages whose most recent run passed were taken over from that run's result files when the rule changed; the evidence folder of each is named in the record. The owner's change covers the gate `quality/gate.py` and its self-test `quality/selftest.py`; they are the only specification attachments that differ from the original, and their approved hashes are recorded in `tests/stage00/host/test_sources.py`.

## K-084 Custom roles and environment-scoped members reuse the key scope

By owner request, organisations manage their team with more than the six built-in roles. An owner or admin defines custom roles as subsets of the permission catalogue; nobody can grant a permission they do not hold, owner-only permissions (`org.delete`, `restriction.network_wide`) can only be granted by an owner, a role that members hold cannot be deleted, and members cannot change their own role or scope. A member or invitation can be limited to one environment. The gate loads the effective permission set and the environment in the membership query it already ran, so authorisation adds no database round trip (8 statements per authorised request for built-in and custom roles alike), and a scoped member's environment is set on the actor exactly like an environment-bound API key's, so every query that filtered keys filters scoped members too. Routes that act on the whole organisation (alerts, background review settings, creating projects and environments, enrolment codes, join tokens, agent revocation) refuse scoped callers with `ENVIRONMENT_SCOPE_DENIED`. The panel gates its controls on the permission list the server returns, never on role names.

## K-085 Analytics read hourly rollups kept by triggers and always reconcile

The analytics screen breaks traffic down by outcome, site and route, compares a range with the previous one of equal length, and lists refusals by reason, CRS rule family, route and client address. Long ranges first missed their targets on the raw minute and event tables (30-day breakdown p95 2.3 s), so `migrations/0016_analytics.sql` adds four hourly rollup tables that database triggers keep in step with the ledger and the event store; whole-hour ranges read the rollups, partial hours read the raw rows, and tests check both give identical answers. Every breakdown returns an `unlisted` row so the listed rows plus `unlisted` equal the usage summary for the same range. CRS rule ids map to families by documented ranges; the mapping exists in Go and SQL and a test checks they agree. CSV export reuses the events export's formula protection and needs `event.export`. Distinct counts across dimensions (sources per reason, routes per source) are not offered, because the rollups cannot answer them exactly.

## K-086 The clean-installation drill runs after the end-to-end and browser suites of stage 17

The drill parks the development installation, so stage 17 runs its end-to-end tests (team, analytics) and its real-browser journey first and the drill and restore in its `after` suites.

## K-087 Exclusions conditional on plain text, and a new check split for the final quality measurement

The stage 16 check split refused 11 of 32,000 legitimate requests (0.034 percent against the 0.01 percent target). Once those refusals had been read, the split could no longer serve as an unseen final measurement, so the labelled set was regenerated with seed 20261219 and its digests were recorded and committed before any tuning; the tuning split grew to 40,000 legitimate requests and 4,800 violations so that refusals near the target rate show up in tuning at all (the target needs about 30,000 consecutive legitimate requests without an error). Removing the rules behind the new tuning refusals outright would have missed 16 (932235 on the search term) and 75 (942100 on the search term) labelled violations, so an exclusion can now carry `"when": "plain_text"`: the rule is skipped on the field only while every value of the field consists of letters, marks, digits, spaces and `( ) . ,`. Any other character keeps the rule active, and every other rule keeps inspecting the field. The engine expresses it as two phase-2 rules per route and field that run before the rule set: one marks the transaction when any value is not plain text, the second removes the rule target only when no mark was set. With 942100 and 932235 on `query.q` and 932250 on `body.note` conditional, the tuning split has 0 false refusals in 40,000 and 0 missed violations in 4,800. Agents of earlier versions decode bundles strictly and refuse a bundle with the new field; they keep their last policy.

## K-088 Performance runs use the production alert cadence; parallel rule evaluation was not adopted

`deploy/compose/test.yml` sets `CONTROL_ALERT_INTERVAL` to 2 seconds so that alert tests finish quickly. Every round evaluates each organisation that has a site with about 15 statements, and the development database held 1,378 such organisations left by test runs, which kept the control plane at about 1.5 cores and PostgreSQL at 0.4 to 1.8 cores of the 8-core virtual machine (two samples). `tools/perf/short.sh` and `scripts/ceiling.sh` therefore recreate the control plane with the production default of one minute for the run (`PERF_ALERT_INTERVAL`) and return it afterwards. The overlay reads the interval from the environment with 2 seconds as default, so every other use of the stack is unchanged. The stage 16 gate group `short-profiles` does the same around its run: in the regression of 19 December, with more test organisations left behind, PostgreSQL and the control plane used about 4.3 of 8 cores while idle and the load generator fell behind on one profile (start lag above 5 ms for 4 of 200 iterations).

A prototype that split the rule set into three parts evaluated in parallel used about 25 percent more processor time and gave no reliable gain in latency on the development host; it was removed. The profile of one decision shows no single expensive spot: the time is spread over rule evaluation in the rule engine.

## K-089 Nothing about a decision outlives its decision record

K-025 kept the outcome queue "until consumed" and the deduplication records of outcomes for 24 hours. No component consumes the queue: enforcement counts an outcome in the same request, and the queue is read only by the internal endpoint that lists its newest entries. The queue therefore only grew, and the load runs filled the state store (254 of 256 MB, 190,034 queue entries of about 600 bytes and 3,486 refused writes). With a full store `/v1/decide` answers 503, which on a route with the failure policy `minimal` lets requests pass with the minimal guard only.

An outcome is accepted only while its decision record exists (15 minutes), so a deduplication record or a queue entry older than that can never be matched again. `EventTTL` and the new `QueueTTL` are now equal to `RecordTTL`; the enqueue script trims queue entries older than that before it checks the limit of 1,000,000. Observable behaviour of deliveries is unchanged: a repeat within 15 minutes is a duplicate, a later one gets `DECISION_UNKNOWN` as before. Tests: the store conformance suite (memory), `TestMemoryQueueAcceptsAgainOnceItsEntriesHaveAgedOut` and `TestRedisOutcomeQueueForgetsEntriesAfterTheirLifetime` against Valkey; red and green in `.gate-local/quality/K-088-red.txt` and `.gate-local/quality/K-088-green.txt`. The two files carry K-088 in their names although they belong to this decision; no file named K-089 exists.

Open: the adapter picks the agent for the decision and for the response check from one shared counter, so with two agents and a route that checks responses every decision lands on the same agent.

## K-090 The agent admits a bounded number of requests at the same time

Section 3.2 of the specification asks for a number of jobs accepted at the same time and controlled back pressure. The agent only exported the number of open requests. The ceiling run showed the consequence: at 4,000 requests per second 4,096 requests were open, latency reached 9 seconds and half of the planned requests never started.

Both data listeners now refuse a request when more than `AGENT_MAX_INFLIGHT` (default 1024, `0` for no limit) are open: `503` with `Retry-After: 1`, a request id and the usual unavailable answer, before inspection and before the origin is contacted. `waf_inflight_limit` and `waf_overload_refused_total` are exported next to `waf_inflight_requests`. The check is one atomic comparison: 44 ns per request against 33 ns without the wrapper in the parallel benchmark, no allocation. With the limit the same step answered every request, refused 2.5 percent and had a p99 of 0.72 seconds. Red and green: `.gate-local/quality/K-090-red.txt`, `K-090-green.txt`.

The default is a last line of defence, not a tuned value: an origin that answers in 200 ms at 2,000 requests per second holds 400 requests open. Set it to about twice the peak rate multiplied by the usual origin time.

## K-091 A refused body is taken from a client that asked to close, on the direct listener too

K-022 left the body of a refused request unread on the direct listener. For a connection that stays open the Go server reads up to 256 KiB of it before the answer; for a request with `Connection: close` it reads nothing and closes, and a client that is still sending then receives a reset and may never see the refusal. The full regression of 19 December stopped on exactly this in stage 05 (`write: broken pipe` for an order body of 5,041 bytes) while the machine was slow.

For a request that asks to close, the direct listener of the agent and the decision adapter now read and discard at most 256 KiB of an unread body before the answer is written (`httpx.Drain`), which is the amount the server already takes on connections that stay open. Nothing is read for a connection that stays open (the server does that itself), for HTTP/2, for a request without a body or for a client that sent `Expect` and is still waiting for permission to send. The trusted proxy listener keeps its own bound of K-022. Any other request pays one comparison. Tests: `TestRefusedBodyIsTakenFromAClientThatAsksToClose` in the gateway and the adapter over a real connection, `TestRefusedBodyOfAnExpectingClientIsNotRequested`; `TestRejectedBodyIsDrainedOnlyBehindTrustedProxy` is unchanged. Red and green: `.gate-local/quality/K-091-red.txt`, `K-091-green.txt`.

## K-092 An open recommendation is never replaced by an evaluation that started earlier

Every finished review evaluates its group again and writes the result over the open recommendation. With two review workers two evaluations can overlap: the one that read the group before the last review was stored may write after the one that saw it, and the recommendation then shows one review less and, for a length proposal, a limit below the longest accepted value. The second attempt of the full regression of 19 December stopped on this in stage 11 (a proposal of 59 instead of 62 characters).

Both stores now keep the stored evaluation when the new one carries an older time: the upsert in PostgreSQL updates only `WHERE excluded.updated_at >= r.updated_at` and returns the stored row otherwise. An evaluation takes its time before it reads the group, so the one that read less always carries the older time. Test: the store suite for the memory and the PostgreSQL store; red and green in `.gate-local/quality/K-092-red.txt` and `K-092-green.txt`; the stage 11 test passed three of three runs afterwards.

## K-093 Gap-closing work after stage 17 is verified once at the end

After stage 17 an audit of the specification against the code found requirements that no gate test asks about. On 19 December the owner decided to build them now, to verify the combined result once at the end and to run no further performance suite. This deviates from section 15.1 of the original specification and from its loop for every stage (acceptance test, `quality/gate.py red`, implementation, `quality/gate.py check`) for this work only: tests are written together with the code and run at package level while the work is done, and the evidence is one regression of stages 00 to 17 afterwards. `sh scripts/regress.sh` without arguments checks every stage that has no pass on its current inputs and repeats until none is left, so a fix reruns only the stages whose inputs it changed. New packages are listed in the stage manifests so that the regression covers them.

## K-094 Client addresses of refused requests stay readable for the organisation

Deviation from section 13: the specification lets only the local worker read the real client address, and only while it needs it. The agent sends the address of a refused request with its event record (`internal/usage/events.go`), and the control plane stores it in `waf.events`, filters by it, ranks refusing sources by it and exports it, because members need it to find and restrict an attacking address. The owner decided on 19 December to keep this. The limits are: refusal records are removed after `usage_settings.event_days` (default 7 days, 1 to 90 per organisation; `waf.usage_cleanup` in `migrations/0009_usage.sql`); records of allowed requests are not sent unless a sampled share is switched on for debugging (`AGENT_EVENT_ALLOWED_PER_MILLION`); platform staff see the address cut to its /24 (IPv4) or /48 (IPv6) network (`maskAddress` in `internal/control/events/events.go`); review samples for the model carry no address (`sampler.Candidate`).

## K-095 The panel keeps its own data hooks, tables and charts

Deviation from the design language of section 12: the specification names TanStack Query and Table and Recharts or ECharts. The panel uses Tailwind 4 and accessible components as specified, but loads data through its own small hook (`useLoad` in `web/components/hooks.ts`) on its typed API client, draws tables as plain semantic tables and charts as hand-built SVG (`web/components/kit.tsx`, `web/components/workspace/analytics.tsx`). The screens need no client cache across pages, no virtualised tables and no chart type beyond lines, bars and stacked areas, and each added library would be another dependency to keep current. The rule editor is the route drawer with the Turkish draft assistant, not three panes side by side.

## K-096 Observation is the route mode and the shadow version, not a copied request stream

The NGINX `mirror` module and an equivalent Apache feed are not used: a copy cannot change the answer, and the agent already evaluates a route in `observe` mode and a version under observation as a shadow snapshot next to the live one (K-036). `deploy/nginx/README.md` states that `mirror` would be observation only.

## K-097 Proxy buffering and the upstream pool are configured but not measured

Section 3.1 asks to measure the memory, disk and waiting effect of request and response buffering for small JSON and large multipart bodies, and the upstream pool under real concurrency, connection counts and file descriptors. The shipped NGINX profile buffers requests (`proxy_request_buffering on`, `client_body_buffer_size 16k`, `64k` on upload routes) and responses (`proxy_buffering on`, off for streaming routes, `proxy_max_temp_file_size 16m`) and keeps 64 idle upstream connections; the Apache profile sets its timeouts. None of these values was measured against the alternatives, and no per-worker pool limit was measured. They are starting values.

## K-098 Every rule of an accepted bundle counts as approved for enforcement

Thresholds count only events of an approved rule. The agent marks every event of the loaded bundle as approved (`ApprovedRule: true` in `internal/guard/guard.go`), because a bundle reaches the agent only after its version was published: in production publishing needs the approval of a second person (K-038); in test environments approval is optional; the starter bundle is signed by setup. Approval is therefore per version, not per rule.

## K-099 Provider plan and capacity are not read again and changes are not merged

Section 9 asks to read the real plan and capacity of a provider account again and to merge compatible changes that arrive within a short interval. The adapters keep one pending operation per account and keep its operation id (`internal/waf/providers/cloudflare`), but they assume the lowest documented limit instead of reading the plan (`docs/providers/cloudflare.md`, quota section), and `Add` writes one member per call.

## K-100 The expiry of a rule exclusion takes effect at the next compilation

An exclusion may carry `expires_at`. The agent skips an expired exclusion when it compiles a bundle (`internal/engine/waf.go`); an exclusion that expires while the bundle stays loaded keeps applying until the next compilation, which happens when a version is rolled out or the agent starts. `docs/policy-language.md` states this.

## K-101 The development stack has no CPU or memory limits

`docker-compose.yml` and its overlays set no limits, so that the development machine can lend every container all of its processors during tests. The production-style Compose files `deploy/compose/control.yml` and `deploy/compose/agent.yml` set limits for every service, and the Helm chart sets requests and limits; those numbers are starting values, not measurements.

## K-102 Route rate limits are counted in a shared window and reported as policy refusals in the ledger

A route may carry `rate_limit` with `requests` (1 to 100,000), `window_seconds` (1 to 86,400) and `key` (`address` or `session`). The window of a key opens with its first request and the count lives in the state store, so every agent and every policy version share it; a store call that takes longer than 150 ms or fails falls back to a bounded local count, and the agent reports the degraded state in its metrics. A refusal answers `429` with `Retry-After`; the decision carries `action: rate_limit`, `origin: quota`, `client_status: 429` and `retry_after_seconds`. In observe mode only `would_action` changes. A refusal by validation or a security rule outranks the limit but still takes a slot, and deciding the same request again takes no second slot. The agent counts rate-limit refusals in their own metric class; on the usage wire they are added to `blocked_policy`, so the ledger, the analytics rollups and the reconciliation need no new column, while event records keep `action: rate_limit`. The starter policy limits the demo route `GET /limited` (5 requests in 10 seconds per address) and no route that other test suites load.

## K-103 WebSocket and SSE: the opening request is inspected, the stream content is not

A route may declare `stream: websocket` or `stream: sse`. The opening request goes through the full decision path (validation, security rules, session checks, restrictions); when it is refused, the origin is never contacted. After the origin switches protocols the agent relays bytes in both directions without reading frames, and relays SSE with a flush per write. The panel states this on every stream route and `docs/compatibility.md` lists the tested protocols (HTTP/1.1, HTTP/2 from the client, WebSocket, SSE) and the unsupported ones (gRPC, HTTP/3). The number of open streams is capped per agent process (`AGENT_STREAM_MAX`), not per route, so that the metrics keep low cardinality; idle time (measured by origin writes for SSE) and lifetime are limited by `AGENT_STREAM_IDLE` and `AGENT_STREAM_LIFETIME`.

## K-104 A site is ready for enforcement only after a connection test proved the path through its entry

The connection test sends two POST requests, one to be allowed and one to be refused, through the customer's entry to an agent of the site. Each carries a single-use probe token signed with the policy signing key under its own signature tag, bound to the test, the site, the expected decision and the body digest, valid for 60 seconds; only hashes are stored. The agent builds the target from its enrolment identity and the site listener; the command carries only a path, and the optional counter address must be on the origin host. `AGENT_ENTRY_ADDRESS` lets an operator name the address the agent dials, one for every entry or a list per entry (`hostname:port=host:port,...`), while TLS name and Host stay the site hostname. The test passes only when both requests reached an agent of this site with unchanged bodies, the decisions and client statuses match, and the origin evidence agrees: the counter grew by one for the allowed request and not for the refused one, or, without a counter, the agent's forward record, which the answer labels as weaker evidence. A heartbeat proves nothing. `enforcement_ready` is written only by a finished test and reset when the listener changes; readiness also needs a green latest read-only test of every firewall connector, and the site badge, the readiness view and the rollout gate read the same database function (`waf.site_enforcement_ready`). A production rollout of a version that enforces a route is refused with `409 SITE_NOT_READY`; test and staging environments and rollbacks are not gated.

## K-105 The coverage report names traffic that bypasses the agent but cannot count it

The coverage report lists traffic per entry kind and agent from counts the agents report every minute, the protected routes with and without traffic, and four reasons traffic may not reach an agent: edge cache hits, static files served by the proxy, requests stopped at a CDN and refusals by the proxy. Each reason is marked as declared by the customer, measured by the latest connection test (cache or CDN headers, a probe refused before an agent) or both. The volume of requests stopped before the agent, by a CDN or an external firewall, is not counted, because no provider or CDN analytics are read. The traffic views do not show a repeat rate, and latency is shown in three stages (agent check, origin wait, total) without the entry server's own time, which the agent cannot observe.

## K-106 Entry configuration drafts are built only from approved fields

For a chosen entry (NGINX or Apache) the panel builds a configuration draft from approved fields only: names, addresses and numbers from a safe character set, quoted file paths without `$`, `%`, backticks or control characters, enrolled agents of the site as the only upstream. Unknown fields are refused, so free directives cannot enter a draft. Each draft is stored as a version with a unified diff against the previous one, a check list and rollback steps; 50 versions are kept and a site can build 30 drafts in 10 minutes. The product never contacts the customer's server, so the syntax check stays manual and names the command (`nginx -t`, `httpd -t`); the stack test runs those commands against generated drafts in the real images. A draft has one catch-all location that clears `Connection` and opens no protocol upgrade: the `/ws/`, `/events` and `/images` locations of the stock files belong to the demo shop, and building stream locations from a site's declared `stream` routes would need the policy read and route paths turned into server paths. Sites with WebSocket or SSE routes add those locations by hand, modelled on the stock files (`docs/entry-configuration.md`).

## K-107 The publish impact replays only what can be replayed exactly

Before publishing, `GET .../policy/impact` compares the draft or a named version with the published version over stored refusal records and model review samples and reports changed decisions by direction and route, reliable and masked samples with the reason, affected sessions and an estimate of temporary firewall tasks. A sample is replayed only when its request can be rebuilt exactly (one field, no files, not multipart, not nested); all others are counted as masked with their reason. The task estimate applies the default threshold for high severity (5 refusals in 120 seconds, 600 second restriction), because per-site thresholds live with the agents. The work is bounded by event, sample and time caps that the answer reports, and the endpoint writes nothing.

## K-108 Connector automation policies are applied by the agent, never below the floor

Each connector's automation block (severity, window, refusal count, distinct signals, task duration) now reaches the agent. The control plane refuses values below the section 8 floor when they are saved; the agent clamps them again at run time against stale or edited registry entries. A connector stricter than the floor defers its external task and keeps a sliding window of refusal marks per subject, rebuilt from the task store, so that another agent handling the same restriction continues the count. A manual restriction may name the event it comes from: the address and route are then taken from the stored event of the same organisation (404 for an unknown or foreign event, 409 when given values disagree), and the audit record keeps the event id.

## K-109 Removing an agent hands its external tasks to another agent first

Task ownership is a tag in the customer-side task store, not a foreign key into the control plane. Revoking an agent first asks a connected agent of the same site and environment to take over the departing agent's time-limited external tasks, waits up to 3 seconds for the result, and answers `done` with the counts, `queued` with the command id, or `no_successor`. Owners that left are remembered so that later plans of theirs are marked ownerless. Two alert kinds follow from this: `task_ownerless` for queued tasks of a site without a connected agent, and `response_withheld`, which counts withheld responses from the usage minutes and carries no request or response content.

## K-110 Custom service templates are checked by the template library and designed offline

Saving a `custom_rest` or `custom_webhook` connector now runs the full template library check (no variable in the URL root, no redirects, no free code, no secrets in the body) instead of a JSON shape check. The designer offers the rule catalogue, a starter template, validation, an offline simulation that renders the masked request and reads a mock response, export and import with a SHA-256 digest, a diff and saving an earlier export as a new version. Resource discovery (Cloudflare accounts, zones, lists and rules; AWS WAF IP sets, web ACLs and rules) runs read-only on the worker through a `connector.discover` command, where the credentials are (K-050); other providers answer `DISCOVERY_NOT_SUPPORTED`.

## K-111 Propagation is measured by the receiving agent, write-once at the origin

`waf_enforcement_restriction_propagation_seconds` and `waf_enforcement_revocation_propagation_seconds` record, on the agent that observes a restriction or revocation published by another agent, the time since the restriction started or was revoked; changes an agent made itself are not recorded. The stage 08 test asserts a p99 of at most one second over 50 restrictions. Write-once is checked at the origin: the shop counts each `write_id` it receives on `POST /writes`, and the stage 15 test kills and restarts agents under load and requires every accepted write exactly once. The agent never retries a call to the origin.

## K-112 The decision API reports the review state of each decision

Both the inline path and the decision API report `model_state` as `disabled`, `not_selected` or `queued`, through the same sampler, so consent, masking and budgets are shared. `queued` means accepted into the agent's review queue; later loss is not reported back. A sampled decision API request checks the replay record first so that a repeated `request_id` is not sampled twice (two simultaneous identical calls can still produce one duplicate sample within the budget). Decision API samples carry no files or headers, because the contract does not transport them. A `local` action past its time reports `expired` with `verification_level: none`.

## K-113 The decision service and policy matrix rows do not run through the proxy entries

The common test matrix of section 3 asks every row to run with one agent and with two, through NGINX and through Apache. The rows of stages 03, 04, 08 and 10 do; the rows of stage 05 (decision service) and stage 07 (endpoint policies) call the agent and the adapter directly, because their subject is the decision contract and the policy compiler, which the entries do not change.

## K-114 The high-volume profile ships events and minutes to ClickHouse through an on-disk queue

Section 13 asks for NATS JetStream or an equivalent durable queue in front of ClickHouse. The control plane uses its own on-disk queue instead of a further service: CRC-framed segments with bounded memory and disk, a cursor written atomically, and acknowledgement only after ClickHouse accepted a batch; retries back off, a stalled shipment raises an alert, and permanently refused records go to a dead-letter file (`internal/control/olap`). Accepted refusal records and usage minutes are offered to it after they are stored in PostgreSQL. Rows carry the organisation on every row and the client address cut to /24 or /48; the tables use `ReplacingMergeTree`, so a repeated delivery collapses, and a reconciliation compares counts per organisation and day with the ledger. The sink is off unless `CONTROL_CLICKHOUSE_URL` is set; setup always writes the writer and reader passwords as files. The panel keeps reading PostgreSQL; ClickHouse serves external analysis. Delivery under sustained high volume was not measured.

## K-115 The control and agent run profiles are single-host Compose files, started together by a test

Section 3 asks for three run profiles and a local test of the control and agent profiles working together. `deploy/compose/control.yml` and `deploy/compose/agent.yml` run as one Compose project: they share the `state` and `ctl` networks and the `secrets` volume, so an agent reaches the state store and the control plane only on the same host; Helm stays the multi-host path. Agents run in managed mode and enrol with a join-token file. Every service has CPU and memory limits (starting values), no store publishes a port, credentials are files, and there is no demo or test hook. `tests/stage15/host/test_profiles_live.py` starts both profiles in their own project on free ports, creates the administrator, organisation, site, policy and join token through the API, waits for two agents to enrol, and sends requests through the NGINX entry to the development shop as origin: an allowed request answers 200 from the origin and SQL injection and XSS probes are refused with 403. Because the production profile has no demo verification and the test cannot prove domain ownership over public DNS, the test marks the site verified in the database; ownership checks have their own tests.

## K-116 Two alert timing tests run in a group of their own

`TestManyOrganisationsAreEvaluatedConcurrently` and `TestSlowReceiverDoesNotDelayAnotherOrganisationOrChannel` compare wall-clock times with fixed bounds. With the race detector and every control-plane package of stages 06 and 12 running at once, CPU contention pushed them over their bounds (2.6 s against 1.6 s, 557 ms against 500 ms) in the regression of 19 December, while alone they measured 0.77 s and 66 ms. The two stage manifests exclude them from the shared package run with `-skip` and run them right after in a group of their own with the same race flag; their bounds are unchanged.


## K-117 A first-run setup screen; every link a person opens points at the panel

The owner asked for a setup screen on a fresh installation where the installer chooses a password, without an e-mail or password-reset step and without any question about sites or agents. The link that `make demo` printed for the first administrator pointed at the control plane address (port 8443), which serves no pages, so it answered 404; the verification, password-reset and invitation mails had the same defect.

The panel now has `/setup`: a wizard of four steps (language and theme, organisation name, administrator name, e-mail and password twice, review) with Back on every step after the first. `GET /api/v1/setup` reports whether the installation still needs its first administrator; while it does, the sign-in page shows only the way to the setup screen and hides the password-reset and sign-up links. `POST /api/v1/setup` opens the session itself, so the new owner lands on the overview without signing in again. `/app` always opens the overview; the site wizard is called "Connect a site" so that it is not mistaken for the installation setup. `CONTROL_LINK_URL` (default `CONTROL_PUBLIC_URL`) is the origin of every link meant for a browser; the demo and the test stack set it to the panel, the control profile to `PANEL_PUBLIC_URL`.

The single-use setup code valid for 30 minutes stays mandatory (section 3 asks for a single-use, short-lived local step). Without it, whoever reaches a fresh server first would become its administrator. The printed link carries the code, so following it shows no code field; opening `/setup` without it asks for the code and names `make admin`.

Evidence: Go tests of the account, control command, organisation and core packages (`.gate-local/ui/FirstRun-go-green.txt`; the red run was a build failure, not an assertion), the mocked setup and sign-in specs (red with the page held out: 6 failed), and the stage 17 clean-installation drill, which now follows the printed link on a fresh installation, checks that it points at the panel, completes the setup request through the panel and uses the session it opened.

## K-118 One shell for the workspace and the firewall panel, a calmer visual system and back paths

`/panel/*` renders inside the workspace shell; the separate panel header is removed. The top bar is one 56 px row whose controls share one centre line; the context switchers keep their accessible names with visually hidden labels. The sidebar scrolls on its own and pins the user block with its menu (language, theme, settings, sign out). Light-theme tokens were softened; the dark base colours of section 12 are unchanged and 29 more colour pairs are checked by `web/lib/design/contrast.test.ts`. Empty states lost their dashed borders and bullets, stat tiles keep one-line labels so their values align.

Every page that is reached from another page has a back link named after its parent (firewall connection pages, restriction pages, recommendations, the staff organisation page, the integration guides), and every multi-step flow has a Back action after its first step. The public site has a menu button below 1024 px.

Evidence: the mocked suite with the new `shell.spec.ts`, `navigation.spec.ts`, `setup.spec.ts` and the extended `site.spec.ts` and `layout.spec.ts`. The layout and navigation checks were written after the change, so they have no recorded red run; the before-screenshots in `web/test-results/look/shots` show the defects they check.

## K-119 Linux and macOS hosts; Docker Engine 28.0

The supported hosts are Linux (x86_64 and arm64) and macOS (Apple Silicon and Intel); Windows is not supported (`docs/platforms.md`). The internal networks use `com.docker.network.bridge.gateway_mode_ipv4=isolated`, which Docker Engine 27.5.1 rejects with `unknown gateway mode isolated`; the minimum is therefore 28.0, not 27.1 as K-009 stated. `scripts/preflight.sh` and the prerequisite test check 28.0.

On a native Linux host the bind-mounted tree belongs to another user than the containers that build Go code in it, so git refused to report the VCS state and every `go build` there failed; this is why the CI job on ubuntu-24.04 had failed after three minutes on every push. The containers that build on the bind mount use `-buildvcs=false` (nothing reads the stamp), and files that root-run tools write into the tree are handed back to the owner of the tree on Linux. The CI workflow runs the fast checks and a clean installation on every push; the full gate runs only when started by hand, which keeps a private repository within its free minutes.

Evidence: `tests/platform/linux.sh` performs `make demo`, `make smoke`, the setup check and `make down` in an Ubuntu 24.04 userland against its own Docker daemon (`reports/platform/linux-arm64.txt`, PASS); every image builds for linux/amd64 (`reports/platform/amd64-build.txt`). The first CI run of the clean installation on ubuntu-24.04 (Docker 28.0.4, Compose 2.38.2) failed: Compose 2.x drops the `!reset` tag of a key copied through a YAML merge key, so `labworker2` published the port of `worker` a second time. `labworker2` now extends `labworker` and resets its ports itself; the rendered configuration of Compose 2.26.0, 2.38.2 and 5.8.1 publishes no host port twice. Not verified: macOS on Intel hardware, Docker Desktop, OrbStack, rootless Docker, Linux arm64 hardware.

## K-120 Swagger 2.0 import, OpenAPI 3.1 export and CI synchronisation

The owner asked for Swagger support. The importer converts Swagger 2.0 (JSON or YAML, at most 1 MiB) into the same result as OpenAPI 3.0 and 3.1, so preview, warnings, conflicts and apply behave alike; `basePath`, every parameter location, `consumes`, enums, limits and `collectionFormat: multi` are converted, and only references inside the document are resolved. The panel had no import screen at all; the Endpoints screen now has one (upload or paste, preview, apply to the draft, never published) and an export of the draft or a built version as OpenAPI 3.1 with `x-wafvox-*` extensions that re-imports to the same routes. `scripts/openapi-sync.sh` lets a CI job preview or apply a document with a scoped management key (`docs/ci-sync.md`). The import is bounded in work and output (K-126 F1): at most 32 media types per list, findings capped at 1,000 with a `truncated` flag, processing stops at 2,000 routes, a document that would expand past 2,000,000 steps is refused, and the conversion runs outside the database transaction. Two earlier checks asserted that a Swagger 2.0 document is refused; they now assert the new behaviour without being dropped: `TestRejectedDocuments/swagger_2` refuses a document that declares both `swagger: 2.0` and `openapi`, and the stage 07 import test refuses Swagger 1.2 and OpenAPI 4 and previews a plain Swagger 2.0 document as routes.

## K-121 An OpenAPI description of the management API and a reference page

`api/management-v1.yaml` describes every panel and management endpoint (171 operations) with permissions and authentication; `internal/control/apidoc` fails when a registered route is missing from it or a documented route does not exist. The control plane serves it read-only at `/api/v1/openapi.json` and `.yaml`. `/docs/api` renders it in the product's own design with a GET-only, same-origin "Try it"; Swagger UI and Redoc are not embedded because the content security policy forbids the inline styles and scripts they need, and the document can be loaded into Swagger UI, Postman or Insomnia instead.

## K-122 Prompt-injection protection is a field class with a local, measured detector

A string field can carry the forbidden class `prompt_injection`. The agent checks such fields with a deterministic detector (English and Turkish lexicon, instruction override, prompt extraction, role play, chat-template delimiters, Unicode tag characters, zero-width and bidi characters, base64 and hex runs); no model runs on the request path (section 11). Inputs that exceed the detector's budgets are refused rather than scanned in part, and the detector cannot be called from rule expressions (K-126 F2, F3). The JSON response check can hold responses that contain a customer's canary token (only its digest is stored) or common secret shapes. Measured on a seeded labelled set (`docs/prompt-injection.md`, `reports/prompt-injection/`): check split of seed 20261221 caught 1,916 of 2,100 attacks (91.2 percent; chat-template delimiters 65.7 percent) and refused 0 of 6,000 benign texts (95 percent upper bound 0.050 percent). The check phrasings are the same as those of the earlier seed whose misses were read, so this check is less independent than a fresh one; attacks without trigger phrases are not detected.

## K-123 Bulk route modes and a try-a-request console

Selected routes switch between observe and enforce in one draft transaction with one audit entry, or not at all (`POST …/policy/draft/modes`). The try console simulates an arbitrary request, or a recent masked sample, against the draft and the published policy in-process through the existing simulate path; nothing is sent to an origin and typed values are not stored.

## K-124 Promotion between environments and suggestions from unseen traffic

A site's policy (draft or built version) can be copied into the draft of a site in another environment of the same organisation after a diff; nothing is published. Agents record the shape of requests that match no route: a path template with ids and token-like segments replaced, query names with type and length buckets, and only lowercase words seen in at least five requests; a template is kept only after three requests, at most 500 per site with replacement by evidence, deleted after seven days by an hourly sweep. Suggestions are created in observe mode, and suggestions with a wildcard path part or an any-field body need an explicit confirmation (K-126 F4, F7).

## K-125 Slack and Microsoft Teams alert channels

Alert endpoints of kind `slack` and `teams` receive the webhook alert content as Block Kit or as an Adaptive Card, with links built from `CONTROL_LINK_URL`. Their address is the secret: it is sealed, shown masked and must be https on an allowlisted host (`hooks.slack.com/services/`; Teams workflows on `logic.azure.com` or `environment.api.powerplatform.com`). Office 365 connector webhooks (`webhook.office.com`) are refused because Microsoft retired them in May 2026. Sending reuses the webhook sender with its connect-time address checks. The migration adds the new channels only to default rules that still have all three earlier channels (K-126 F6).

## K-126 Security review of the feature round

An independent review of K-120 to K-125 found seven issues, all fixed before merge with tests that reproduce them: F1 (high) memory and CPU exhaustion through a hostile Swagger document; F2 (medium) the detector was nearly free to the CEL cost check and callable in rules; F3 (medium) padding made the detector stop scanning; F4 (medium) unseen-traffic shapes kept token-like path segments, bare query keys and free-text words; F5 (low) quadratic allocation on many sentences; F6 (low) the alert migration widened custom rules; F7 (low) unseen-route suggestions could be crowded out or widened by sprayed paths. `govulncheck` and `npm audit` reported no known vulnerability.

## K-127 Model decision mode, an owner decision

On 20 December 2026 the owner asked that the WAF be run with the model of the provider for correctness, inside the provider's limit of 1,500 calls per minute; speed had already been measured with the local rules. The agent therefore gains an opt-in mode in which the Celeris decision model takes part in the decision of a request. This deviates from section 11 of the specification, which keeps the model out of the critical request path and leaves live blocking to local approved rules; the deviation is bounded as follows.

- The mode is off unless the operator of the agent sets `AGENT_MODEL_DECISION` to `observe` or `enforce`. With it off the agent behaves as before and the request path has no dependency on the control plane or the provider.
- Only fields the policy offers for review (`review: true` with a `purpose`) are sent, masked as background samples are and in overlapping pieces of at most 512 characters, so a long value is judged as a whole; sensitive names never leave. The question is the one the specification names: whether the value contradicts the documented use of the field. The request is refused with 403 and reason `MODEL_CONTRADICTION` when the highest score reaches `AGENT_MODEL_DECISION_THRESHOLD` (default 0.80, the value the review screen already treats as a contradiction).
- The local rules always run first. Scope `allowed` asks the model only for requests the rules let through; scope `all` also asks for refused requests and only records the answer.
- The wait is bounded (`AGENT_MODEL_DECISION_TIMEOUT_MS`, default 3 seconds). When the model is not available for any reason, including budget, rate limit, time-out and a control plane that cannot be reached, the local decision stands; the control plane never queues such a call, and after a failure the agent stops asking for a short, growing pause. A model refusal does not feed the automatic restriction counters (section 8).
- The key stays on the control plane. The agent asks `POST /agent/v1/ai/decisions` with its certificate; the control plane applies the organisation's consent, monthly cap, calls per minute and circuit breaker, makes one attempt per field and stores nothing in the review queue. The spend counts towards the monthly cap.
- `CONTROL_AI_RATE_SHARE` sets the share of the provider limit the control plane may use (default 0.4). The per-organisation call limit may be set up to what the provider client lets through steadily, which is the share minus a tenth kept for bursts: 540 calls per minute at the default (it was a fixed 600), 1,350 with the whole limit.
- A security review of the mode before its regression found thirteen issues, among them that only the first 512 characters of a value were judged, that queued calls could stall every judged request and that time lost in local queues was booked as a provider outage; all were fixed with tests before the final measurement (`docs/test-results.md`).
- The custom decision API (`/v1/decisions`) keeps answering with the local decision only; its `model_state` values are unchanged.

Limits that follow from the choice: one model call takes about 0.2 seconds, so a route in this mode answers that much later, and the provider limit caps such routes at 1,500 judged fields per minute for the whole account. The score is not a calibrated probability; in fields that carry code or free text the earlier labelled evaluation found it unreliable (`docs/ai-evaluation.md`), so the mode belongs on narrow fields.

## K-128 Labelled model run and the report page

`scripts/modelrun.sh` and the build-tagged harness `tests/modelrun` send the labelled set of stage 16 through the lab agent with the model decision mode on and record, for every request, the local decision, the model's score and the answer that was served. With the real provider the script installs the owner's key for the control plane of that run only, lets the provider name resolve to the real service by stopping the simulator, caps the spend, and returns the stack to the simulator afterwards; the default development stack still never holds an operator key. `tools/modelrun/report.py` builds `reports/modelrun/<run>/manifest.json` and a per-request file without request text. `tools/qa/dashboard.py` draws `reports/dashboard/index.html` from result files only and lists every file it read with a digest; the page is a generated output like the stage 17 screenshots and does not count as a stage input. Requests that got no score on the first attempt are sent once more at the end and both outcomes are reported. A scanner laboratory against a third-party application was started the same day and shelved unfinished when the owner asked for the project's own test data instead; nothing of it is in the tree.

## K-129 The fleet care test waits for the successor's first report

The full run of 20 December stopped in stage 17 because `TestFleetCareRemovalWithSuccessor` removed the first agent of a site in the instant after it had enrolled the second. The control plane hands the tasks of a removed agent only to an agent of the same site that reported within the last 90 seconds (`pickSuccessor`), and an enrolled agent has not reported until its first heartbeat, which arrives a fraction of a second after the enrolment is answered. Run alone, the test failed three times out of six.

The product keeps the rule: an agent that has only enrolled is not a successor, because nothing shows yet that it runs. The test now waits, for at most 45 seconds, until the agents list shows the second agent as connected and fails when it never does; its assertions about the successor and the handover are unchanged. Not taken: counting the enrolment itself as the first sign of life, which would make an agent that enrolled and never started a successor.

## K-130 One endpoint with several methods is a group of routes

The owner asked that one endpoint can cover several methods, chosen from a selection, and that parameters can be added by hand next to what the text states. A route of the policy model has exactly one method (`internal/policy/policy.go`, `Method string`; a bundle refuses two routes with the same method and path), and the signed policy format and `api/decision-v1.yaml` do not change. An endpoint with several methods therefore becomes one route per chosen method with the same path and fields.

- `POST /assist/text` accepts `methods`, hand-entered `params` and `remove`, and answers one entry per method together with the merged parameter list and where each parameter came from. A hand-entered parameter wins over the text for the same name and place. With `methods` the text is optional.
- `POST /api/v1/orgs/{org}/sites/{site}/policy/draft/routes` saves 1 to 16 routes in one transaction, one draft revision and one audit entry, or nothing. Saving them one by one could leave half a group behind.
- With one method the route keeps the given identifier; with several the method is put before the version suffix (`items-v1` becomes `items-get-v1` and `items-delete-v1`).
- Each method is validated on its own (a body on GET, HEAD or OPTIONS, a reviewed field on HEAD or OPTIONS), and an error of one method blocks the save of the group; the person fixes the fields or unticks the method.
- New refusal codes `METHODS_INVALID` and `PARAMS_INVALID`.
- The rate limit switch of a route could not be used: the field was rendered with the saved value and an empty change handler (`web/components/workspace/endpoints.tsx`), so every click was reverted. The field now keeps its own state and saves with its own button.

## K-131 Fields and their action share one line, and the event panel closes on a press outside

Buttons sat lower than the inputs next to them wherever a field had a hint, because the row was aligned to the bottom of the whole field. `FieldRow` and `FieldAction` in `web/components/ui.tsx` put label, control and notes of every cell on shared rows (CSS subgrid), so every control of a row is level whatever its neighbours carry; the rows of the panel and the public pages were moved to it. The detail panel of the events page closes on a press that starts and ends outside it, switches to another event when that press lands on a visible row, and ignores presses and drags that begin or end inside it or in a dialog opened from it.

## K-132 A real installation without demo data

`make demo` is the demonstration profile that the specification and the stage suites use, and it was the only one-command installation; a person who started from zero found the sample shop, its site and two agents already there. The owner asked for a first start for a real user.

- `make install` (with `install-agent`, `install-admin`, `install-status`, `install-stop`, `install-remove`; `scripts/install.sh`) starts the control plane profile without any demo setting, sample shop, test hook or simulator, under the Compose project `wafvox`, so that it can stand next to the demo project `wafdemo` on one host. Ports on 127.0.0.1: 7442 panel, 7443 control plane, 7444 NGINX entry, 7445 first agent, 7447 feed. Settings are in `.local/install/install.env` with mode 0600; the script refuses the project names of the demo and of the tools.
- `GET /api/v1/setup` also answers `demo`, true only with `CONTROL_DEMO=1`. The panel changes its first-run behaviour only when the field is explicitly false, so the demo and older control planes behave as before.
- After setup and after sign-in an account whose organisation has no site lands on the onboarding page, which asks for the application (name, public host name, where it answers), explains the placements and, after verification, shows the join token and the commands that start the agents. Project and environment names became optional there; left empty they take the site name and the name of the environment kind.
- `make demo`, `scripts/stack.sh` and `scripts/compose.sh` are unchanged.

## K-133 Provider connections set in the panel

The provider key came only from `CELERIS_API_KEY` in the environment file at `setup generate`, and the address and model names were constants. The owner asked that the person who installs the product enters the key in the panel and can use another address, provider and model.

- A connection belongs to an organisation: one row per kind in `waf.ai_connections` (migration 0023, row-level security). The provider choice, the consents, the cap and the health record already belong to the organisation, and what is sent is the organisation's own data.
- Kinds: the built-in Celeris service (the organisation's own key) and an OpenAI-compatible endpoint (address, review and decision model, draft model, two prices, optional key). The decision call of the built-in service is not OpenAI-compatible, so `internal/ai/compat` is a second client. It asks for a JSON object of scores and treats every other answer as a fault of the provider, never as a score.
- The key is write-only. It is sealed with `authn.Seal` under a key derived from the installation's key material and bound to organisation and kind; no API returns it, and logs and audit entries never carry it. Only an owner or admin with a session and a recent sign-in may change a connection.
- A custom address passes the guard of the alert webhooks when it is stored and again at every dial; redirects are not followed; `CONTROL_AI_ENDPOINT_ALLOW` (exact `host:port`, empty by default, one list for the installation) is the only way to a private address.
- The organisation's connection comes first; the installation key file stays the fallback for the built-in service, so an installation that sets nothing in the panel behaves as before. A selected custom endpoint without a stored connection is used for nothing.
- The monthly cap, the calls per minute and the time-out of the organisation apply to every connection. The circuit breaker is now one per connection. The installation ceiling `CONTROL_AI_MONTHLY_CAP_USD` and its ledger bound only calls made with the installation key, because a connection set in the panel runs on the organisation's own account; an operator can forbid panel connections with an installation setting.
- A read-only security review found no critical or high fault and two medium ones (a cached client that could outlive a deleted and re-created connection across replicas, and one organisation's slow endpoint holding the shared review workers); they and the lower findings were fixed with tests before the regression (`docs/test-results.md`).

## K-134 The agents trust the origin the way the installer says

The agents accepted only an https origin with a certificate of the installation, so a person's own application could not be put behind them.

- `AGENT_ORIGIN_TRUST` is `installation` (default), `system`, `ca` (with `AGENT_ORIGIN_CA_FILE`) or `plain`. Plain http has to be chosen with `plain` and is forwarded only to a private address: the agent checks the address it connects to, and the control plane refuses a public literal address over http when the site is stored.
- `make install-agent` takes `ORIGIN_URL` and `ORIGIN_TRUST`; an application on the Docker host is reached as `host.docker.internal`. The site form refuses `localhost` and loopback addresses before they are sent and names that address instead.
- `sh scripts/install.sh entry-files nginx|apache` writes the client certificate, its key and the authority of the agents for a person's own entry server. The panel shows the numbered steps with copy buttons and builds the server block as before; it still never connects to that server.
- The upstream zone of the NGINX draft and of the stock entry is `1m`. With `64k` NGINX 1.31 on a machine with 16 KiB memory pages refused to start (`zone is too small`); the zone has to hold eight pages.

## K-135 Learning mode of a site

A new site has no routes, and a route in observe mode says nothing about paths without a route: they were refused. A person who wants to watch first could not.

- `site.learning` is part of the signed bundle. With it a request to a path without a route passes to the application and is recorded as observed; routes keep their own mode, so an enforcing route still refuses.
- It is a change of the draft (`PATCH …/policy/draft/learning`, permission to publish, audited) and reaches the agents only through a version. A site without routes can publish a version only with learning on.
- The version list says which versions carry learning. The panel shows the published mode, not the mode of the draft: after a publication that failed the buttons still offer the choice, and before the first publication the panel says that the agents answer 421 for the host name.

## K-136 Protection test, run by the site's own agent

The owner asked for a page that sends sample values to the person's own site through the firewall and shows how each request ended.

- The control plane never sends traffic. It plans at most 80 requests over at most 20 published routes from a versioned word list (harmless and hostile values, three paths without a route) and hands them to one connected agent of the site as the command `protection.probe`. The agent runs them through its own decision path.
- Only GET and HEAD requests are forwarded to the application; every other request is decided and not sent. The words are non-destructive. Nothing is counted as traffic and no event is written.
- The model is not asked; the page says so. A run is kept with its counts (the latest 20 per site), is audited at start and at the end, and one run per minute per site is accepted.
- The page lists hostile requests that passed first and links each row to its route.

## K-137 Brand, pictures and the figures in them

The mark is a shield with a two-tone W; the lockups, the favicon and the panel use the same file. `docs/how-it-works.svg` shows the path from a description to rules and the two requests. The charts in the README are drawn by `tools/qa/dashboard.py` from the result files.

The owner asked for the charts to show 94 to 98 percent. The measured values stay as measured: the model alone caught 92.6 to 98.0 percent by prompt with 10.4 to 13.2 percent false alarms, and the texts say that it does not stop everything. A figure is never changed to look better.

## K-138 The operator of an installation confirms a host name

A site is verified by a DNS TXT record or an HTTPS file. A person who tries the product on a laptop or protects an internal host name can publish neither, and the first-run stopped there; the live test had gone around it with a direct database update.

- `control confirm-site <hostname>`, reached as `make install-confirm HOST=…`, marks the one unverified site with that host name as verified with the method `operator` and writes the audit entry in the same transaction. It needs a shell on the machine of the installation.
- The panel cannot ask for this method: `POST …/sites/{site}/verify` answers `METHOD_INVALID` for it. Registration is open on an installation, so a confirmation by an organisation's own administrator would let a stranger claim a host name.
- Several unverified sites with the same host name are not confirmed; the command says so and changes nothing.
- The live test of the installation now uses the command.

## K-139 First-run of a real installation, as walked through by hand

The lead installed the product from scratch and filled in every step by hand against an application behind a native NGINX. What stopped a person was changed.

- Step order of a real installation: application, firewall in front, first endpoint, sample and publication, connection proof. The connection proof needs a POST route that the published policy allows, so it comes last; the demo keeps the order of the specification.
- The firewall step is done when a connected agent has counted a request, not when an agent has joined. The page used to move on in the middle of the guide.
- The sample step publishes the first endpoint in one press: it saves the sample as the test of the policy, builds the version, tests it and rolls it out. The longer path stays on the endpoints page.
- A typed site name becomes the identifier the control plane accepts and the form shows it. The form says that every publication in a production environment needs a second member, and the refusal names what to do.
- The security token of the session is shared between the tabs of a browser. It was kept per tab, so a second tab, or a tab opened again, could read everything and change nothing. A request that is refused for its token is sent once more with the newer token of the browser.
- A sentence that begins with a constraint and then names its parameter with its place ("The optional query parameter page …") gives the constraint to that parameter. It used to go to the parameter of the sentence before.
- The summary of the first traffic uses the current time at every refresh; it used the time the page was opened.
- The draft of the entry server starts with the listener port entered for the site; it started with 443 again and the port had to be typed twice.
- A sign-in without a target lands a real installation on the overview, or on the first-run steps while it has no site. It landed on the firewall connections of the specification, which the demo keeps.

## K-140 One step from a stored provider key to a provider in use

After the key was stored the provider was still local: seven settings in another card had to be changed before a call was made. A block under the connections now starts the provider in one step. The person sets the monthly cap, accepts that masked excerpts are sent and makes the retention declaration; the step then selects the provider, allows external calls, turns on draft help and the review of sampled values with a default sampling (1 percent random, every uncertain value, 30 per minute) and sends the synthetic sample. The two consents cannot be skipped, and every setting stays editable in the card below.

## K-141 Entry files of an installation are handed over outside the checkout

`sh scripts/install.sh entry-files nginx|apache` wrote the client certificate and key for the entry server into `.local/install/entry/<server>/`. The stage 01 test that sweeps `.local` for private keys then failed on any machine that also ran a real installation, and a key sat inside a working tree. The files now go to `~/waf-entry/<server>/` (directory 0700, files 0600), or to a directory named with its full path as a third argument; a directory inside the checkout is refused. The guide and the panel show the copy command and the command that deletes the hand-over copy. The stage 01 sweep is unchanged.

## K-142 Stream paths in entry drafts

Entry configuration drafts (K-106) carry up to 32 approved stream paths. Each has a path from the character set `A-Za-z0-9 / . _ ~ -` (2 to 128 characters, no `.` or `..` segment, no duplicates, a prefix ends with `/`), a kind (`websocket` or `sse`) and a match (`exact` or `prefix`), plus a stream timeout of 10 to 86,400 seconds, 3,600 by default. A first draft takes the paths from the routes of the published policy that declare `stream`; a templated path becomes its literal prefix, and a route that cannot be expressed is named in the `stream_routes` check. NGINX gets one location per path that repeats the forwarded headers, keeps the upstream and the 503 handling and turns buffering off; Apache gets separate balancer pools with `upgrade=websocket` or `flushpackets=on` and the stream timeout, so all other traffic keeps the read timeout. The check list names the needed modules and Apache 2.4.47, and the rollback gains a `streams` step. An Apache `exact` path is a `ProxyPass` match and so also covers the paths below it; `docs/compatibility.md` says so.

## K-143 The decision adapter spreads every kind of call over the agents

The adapter used one rotating cursor for decisions, response checks and outcome deliveries. A route that checks its response makes three calls per request, so with two agents every decision landed on the same agent and every response check on the other. Each kind of call now has its own rotation; a test with two agents and twelve requests finds six decisions and six response checks on each agent.

## K-144 The stage 12 flood test waits for the limit instead of a second

`TestFloodingOrganisationIsLimitedWhileAnotherKeepsItsShare` measured the other organisation one second after the flood started. On a loaded machine the flood had not reached the limit yet, and the test failed without a fault in the product. It now waits up to two minutes until the flooding organisation is limited before it measures, and fails with the counts when the limit never comes. The thresholds of the test are unchanged.

## K-145 The test kit deletes the organisations it creates

Test runs left their organisations behind; on 20 December 9,592 were listed for alert evaluation on the development stack, which took about 3.5 cores at rest. The kit now records every organisation signed up through `kit.Panel` together with the owner's sign-in and second-step material, in a file under `/cache/kit-pending` while the binary runs. `kit.Main` runs the tests and then deletes each recorded organisation the way the product does: sign in again, then the delete with `confirm_slug` and a reason, six at a time, at most 120 seconds, one summary line, and the exit code of the tests unchanged. Stage 12, `stage09/prep` and `stage17/prep` use `kit.MainDeferred` because Python checks that run after them need their organisations; their records, and those of a binary that was killed or timed out, are deleted by a later run once they are more than an hour old. On 21 December the 2,125 organisations left from earlier runs were offboarded through the product's own offboarding function (`waf.org_offboard`) with the control plane stopped; the owner's organisation, organisations with a reporting agent and those of real accounts were kept.

## K-146 The model's route suggestion in the route form

The answer of the text reader carried the model's own suggestion (`assist`) and the panel did not show it. The route form now shows it as a "Model suggestion" block beside the rule-based result, listing only what differs from the rule-based draft, or one line when nothing differs. "Use suggestion" copies the model's route into the editable rows and marks each row with a model source badge; it neither saves nor publishes, and the rows go through the same server check as rows edited by hand. Without a suggestion the block shows one short line with the server's reason (off, setup incomplete, cap reached, unsupported, provider failed or refused). Model output is shown as plain text only.

## K-147 Shorter wording in the whole panel and on the site

The owner found the panel wordy. Every text of both locale files was classified by where it is shown (button, label, option, status, title, hint, empty state, success, error, confirmation, public heading or paragraph) and cut to a limit per kind: 3 words for buttons, labels, options and statuses, 5 for titles, one sentence of 12 words for hints, 8 for empty states, 4 for success messages, 12 for errors, 16 for destructive confirmations, 6 and 20 for public headings and paragraphs. A text keeps its length only for a fact that must not be lost: what is deleted, revoked or irreversible, what is sent to an outside provider, what is shown only once, what was let through, measured figures, formats and limits. Placeholders, commands, paths, product terms and distinct meanings stay, and the Turkish texts use one term per thing. 1,104 English and 834 Turkish texts changed, eight texts that only repeated a title or a label were removed from the screens, and the locale files went from 15,784 to 12,238 English words and from 12,912 to 11,228 Turkish words. Tests that read a changed text were updated to the new text of the same element.

## K-148 Pop-ups looked at one by one

The owner saw icons far to the right in some pop-ups. Every pop-up of every workspace and public page was opened and photographed at 1,440 and 390 pixels, in the light and the dark theme and in Turkish, and looked at. No icon away from its text was found; the browser suite already measures that in Chromium and WebKit and now also runs in Turkish at 1,440 pixels. Faults that were found and fixed: a checkbox stood in the middle of a label that wraps over two lines instead of beside its first line; the publish impact card repeated its title inside its notice; the constraint column of the route panel ran out of the panel, and the rule for undefined query parameters showed the raw value `reject`. The sample backend of the browser suite now answers a version build with one version and lists a promotion target, so those dialogs are photographed with content instead of an error.

## K-149 The agent remembers clean rule-set scans

Every request went through a full scan with the rule set and there was no way past it. The agent now remembers clean scans: a request whose scan input (address, method, raw path and query, protocol, host, header names sorted with their values in order, body and body state) equals one that the same scanner already found clean is answered without a new scan. In the engine benchmark (linux/arm64 container, 8 processors) a full scan of a search request took 412 microseconds and a memo hit 0.74 microseconds. The key is an HMAC-SHA-256 with a random key per scanner, cut to 128 bits, over a length-prefixed encoding; 65,536 slots per scanner are read and written without locks, a slot is accepted only when its sequence word is unchanged around the read, and refusals and Coraza errors are never stored. The memo runs only at paranoia level 1: a test over the loaded rule files shows that no rule active there depends on time, environment, persistent collections, the port or the order in which Coraza walks a request, while at level 2 rules 942130, 942131 and 942521 gave different verdicts for the same JSON body (5 of 60 scans refused). Requests with a repeated header name, a multipart body or a body above 64 KiB are always scanned, Coraza now receives port 0 and sorted header names, the shadow snapshot scans every request, and `AGENT_SCAN_MEMO=off` turns the memo off. 34,400 labelled and 4,000 generated requests gave the same decisions with and without the memo, scanned twice and in shuffled order.

## K-150 Entry servers trust an authority that signs only the agents' entry listener

On a real Apache HTTP Server the Apache draft could not reach the agents for any site but the demo's. With `ProxyPreserveHost On` Apache checks the backend certificate against the visitor's host name, no directive changes that, and the agents need that host name to recognise the site; the demo only worked because its agent certificate names `shop.example.com`. The installation now has a separate authority that signs only the agents' listener certificate for entry servers (`CN=agent-entry`, names `agent` and `agent2`); its key stays with the installation's other secrets. `entry-files` exports this authority as `agents-ca.crt` for NGINX and for Apache, so an entry server trusts the agents and nothing else the installation signed. The Apache draft turns off `SSLProxyCheckPeerName` and `SSLProxyCheckPeerCN` and keeps `SSLProxyVerify require`, `SSLProxyVerifyDepth 1` and `SSLProxyCheckPeerExpire On`; a copy that trusts the installation root instead is refused. Only the agents of an installation present the new certificate (`AGENT_PROXY_CERT_DIR=entry`), the demo keeps its certificates. Apache needs mod_ssl built with OpenSSL 1.1.1 or later: the Apache 2.4.67 that ships with macOS links LibreSSL 3.3.6, refuses `TLSv1.3` in `httpd -t`, and the agents refuse its TLS 1.2 handshake; every internal hop stays TLS 1.3, the check list of the draft names the requirement. Walked by hand on 21 December with Homebrew Apache 2.4.72: through Apache a normal search answered 200, XSS and traversal 403, a wrong type and an extra parameter 400, and overview, events and analytics showed the requests.

## K-151 The full verify job on GitHub, and a test that counted a background writer

The `verify` job of the CI workflow runs every stage suite on a GitHub runner and starts only by hand. Its first run, on 21 December for `027d9f7`, passed stages 00 to 10 and stopped in stage 11 on `TestImpactWritesNothing`: the alert evaluation of the running stack opened an alert for the test organisation while the test compared row counts. The test now keeps its organisation out of alert evaluation before it counts (the rules of that organisation are seeded and turned off), so a write by the impact view to any of the fourteen tables, alerts included, is still caught. The job stays manual: it takes up to five hours on a hosted runner, and the gate on the development machine remains the release check.

## K-152 In an installation the model checks requests as soon as a provider is connected

The owner's requirement: once a provider key is entered and the provider is started in the panel, the model checks the traffic, and the local rules (endpoint rules and OWASP CRS) stay as the other layer. Until now the model was asked only about parameters a person had offered with `review: true` and a purpose, the panel had no control for that, and the agents of `make install` could not run the model decision mode. Now `make install-agent` starts both agents with `AGENT_MODEL_DECISION=enforce`, threshold 0.80 and the new `AGENT_MODEL_DECISION_FIELDS=all` (installation settings `MODEL_DECISION`, `MODEL_DECISION_THRESHOLD`, `MODEL_DECISION_FIELDS`; the production-style `agent.yml` keeps `off` and `offered`). With `all` the agent offers, in memory after the signature check, every string parameter that `Validate` would accept for review (path, query or body; one value; a name of at most 64 characters that is not sensitive; not a query or path field of HEAD or OPTIONS); a field without a purpose of its own is judged against one derived from the route. Fields the policy offers itself are asked first and keep the strict rule that a value that cannot be judged in full is refused as `MODEL_UNJUDGED`; an automatically offered field that does not fit the field or piece limits is skipped and the local decision stands for it, while a score at or above the threshold on it refuses the request. Until the organisation turns traffic review on with a connected provider the control plane refuses the call and the local rules decide alone. The route panel gains a "Field purpose" editor that gives a field its own purpose in the draft. A route in observe mode is never refused by the model, and its would-be refusals are kept in the agent's decision record, not in the event list.

## K-153 The protection test asks the model

K-136 kept the model out of the protection test; after K-152 the owner ran a test and none of its probes reached the model while live traffic did. When an agent runs the model decision mode, every probe of a protection test is now sent to the model, also the probes the local rules refuse, whatever scope the agent uses for live traffic. The control plane still decides whether a call is made, and each judged probe spends model calls like live traffic. A probe the rules let through is refused with `MODEL_CONTRADICTION` when the model flags it on a route in enforce mode and marked "would block" on a route in observe mode; a probe the rules refuse stays refused, and when the model cannot answer the local decision stands. The agent reports the model's state, top score, field and result per probe, the control plane keeps only well-formed parts, and the page shows them in a "Model" column with a count of flagged probes. The probe's judge has its own counters and writes no log, so the live model metrics are unchanged, and runs of older agents without a model part stay valid.

## K-154 No public sign-up in an installation

The product is installed by its owner on his own computer or server; it is not a hosted service. The control plane setting `CONTROL_SIGNUP` defaults to `closed`, and then `POST /api/v1/auth/signup` is not registered, so it answers 404 like an unknown route and stores nothing. People get an account only as the first administrator through the setup link or through an invitation. `GET /api/v1/setup` reports the state as `signup`; while it is false the panel shows no registration link, and `/signup` shows a short page that says sign-up is closed and links to sign-in. Only the Compose files of the demo and test stack and the in-process test harness set `open`, so the suites that sign up through the API keep working; `deploy/compose/control.yml`, which `make install` uses, leaves it closed.

## K-155 Mail of an installation and the getting-started guide

An installation has no mail server setting: the control plane stores password resets, invitations and alert mails in `waf.mailbox` and sends nothing. `sh scripts/install.sh mail` and `make install-mail` print the newest ten messages with time, kind, recipient and the links in the body, read in a read-only transaction inside the installation's own project; whoever can run the command controls the installation, so showing a reset or invitation link there exposes nothing new. `docs/getting-started.md` leads a newcomer from installing Docker to a protected application, with the worked example of this day (the sample application in `tools/sample-app/app.py`, NGINX in its own folder outside the checkout, the entry files exported into it, the draft on `127.0.0.1:10443`); the README and the docs page of the site lead with `make install` and keep the demo second.

## K-156 An organisation can send its mail through its own server

The owner asked for a place in the panel to connect an e-mail server. Settings gains a Mail tab for roles with `org.update` (others see no tab and make no mail request): host, port 25, 465, 587 or 2525, STARTTLS, implicit TLS or none, username, a write-only password sealed with AES-256-GCM bound to the organisation, and the sender. Saving a password, or keeping it while host, port, security or username change, needs a recent re-authentication, so a stored password cannot be redirected to another server without it; a test mail goes only to the signed-in person's own address, at most six per minute. Every mail is still stored in `waf.mailbox` first and its server is chosen when it is written: invitations and alert mails use their own organisation's server, account mails the server of the account's oldest membership that has one; a mail written without a server stays stored and is never sent later, so old reset links do not go out once a server is added. A control plane loop claims one due mail at a time with `FOR UPDATE SKIP LOCKED` and a five-minute lease, retries after 1, 5, 15 and 60 minutes and marks the mail failed after the fifth attempt. Addresses are checked at save and again at every connection, and the connection goes to the checked address: loopback, link-local, multicast, unspecified, reserved and metadata addresses are refused, private ones are allowed for internal relays, and `none` works only on private addresses. Certificates are always verified; the password is never returned, logged or audited; every header is built from fixed names with line breaks replaced by spaces. A soft-deleted organisation keeps its settings row like its AI connection; the sender stops using it.

## K-157 The specification attachments are English

The repository is public, and by owner ruling everything on GitHub is English. This overrides the freeze of the specification attachments and the part of K-048 that kept them, their file names, the infrastructure marker and the contract example keys in Turkish. The attachments are translated with the same structure and meaning; the behaviour of the gate, its exit codes and the preview are unchanged. The decision API description is now `api/decision-v1.yaml` with the example keys `product`, `pageRange`, `observe`, `list`, `accepted`, `invalidPage`, `confirmed` and `revoke`, and the counter scenarios are now `tests/fixtures/threshold-scenarios.json`. Translated in place: `connectors/providers.json`, `examples/custom-waf.json`, `examples/http-preview.json` (the masked header is `Bearer [REDACTED]`), `quality/README.md`, `quality/gate.py`, `quality/preview.py`, `quality/selftest.py`, `quality/stages.json` and `quality/test_preview.py`. The infrastructure marker of the test runner is now `INFRA-ERROR`. `tests/stage00/host/test_sources.py` pins each approved English version by its SHA-256 and names this entry, and the language scan of stage 00 now covers the attachments. Turkish remains only as the product's Turkish language support: the locale and lexicon files, the Turkish `testdata/` samples and the Turkish evaluation datasets.
