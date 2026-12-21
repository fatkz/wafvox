# Configuration

Every environment variable that the product binaries and the panel read. The list was produced by reading the code on the date below, not from memory: every string that names a setting in `cmd/agent`, `cmd/control`, `cmd/adapter`, `cmd/worker`, `cmd/setup`, `internal/buildinfo`, `web/server.mjs`, `web/proxy.ts` and `web/lib`.

Sources read on 2026-12-21, after the settings of that day had been added: 142 settings. `tests/stage17/host/test_delivery.py` fails with the name of any setting that the code reads and this table does not list, and of any row that no longer matches a setting in the code.

A default written as "none, required" stops the binary at start when the variable is missing. "unset" means that only the named value switches something on. An invalid value stops the binary at start; nothing falls back silently.

No variable in this table carries a secret into a service. Secrets are files under `SECRETS_DIR`; see "Where secrets live" in [installation.md](installation.md).

## Settings of the binaries and the panel

| Variable | Default | Component | Meaning |
|---|---|---|---|
| `PRODUCT_NAME` | empty, shown as `WAF Console` | control, worker, web | Product name in responses, banners and the interface. Unsafe values fall back to the default |
| `SECRETS_DIR` | `/run/secrets/waf` | agent, control, adapter, worker | Directory with this service's certificates and secret files |
| `HEALTH_LISTEN` | `127.0.0.1:8081` | agent, control, adapter, worker | Plain HTTP listener of `/healthz` and `/readyz`, also probed by the `healthcheck` command |
| `AGENT_LISTEN` | `:8443` | agent | Direct data listener; the client address is taken from the socket |
| `AGENT_PROXY_LISTEN` | `:8444` | agent | Data listener for entry servers, mutual TLS, forwarding headers accepted |
| `AGENT_PROXY_CERT_DIR` | `gateway` | agent | Certificate of the listener for entry servers under the secrets directory: `gateway` (the agent's own certificate, used by the demo) or `entry` (signed by the authority that signs only this listener, used by an installation, K-150) |
| `AGENT_TRUSTED_PROXIES` | empty | agent | Certificate names accepted on the proxy listener, comma separated |
| `AGENT_ENTRY_ADDRESS` | empty | agent | `host:port` the connection test dials instead of resolving the site hostname, or a comma separated list `hostname:port=host:port` that overrides single entries only; TLS name and `Host` stay the site hostname. Empty or an unlisted entry: the probe dials the site's public hostname only, see [connection-test.md](connection-test.md) |
| `AGENT_API_LISTEN` | `:8445` | agent | Decision service and action management listener, mutual TLS |
| `AGENT_API_DECIDERS` | empty | agent | Certificate names with decision permission |
| `AGENT_API_MANAGERS` | empty | agent | Certificate names with management permission |
| `AGENT_API_RATE` | `5000` | agent | Decision requests per second per identity |
| `AGENT_API_QUOTAS` | empty | agent | Decision requests per second for single identities, in the form `name=rate`, comma separated |
| `AGENT_MAX_INFLIGHT` | `1024` | agent | Requests the two data listeners handle at the same time; a request above the limit is answered `503` with `Retry-After: 1` without being inspected or forwarded and counted in `waf_overload_refused_total`. `0` removes the limit. Whole number up to 1000000 |
| `AGENT_SCAN_MEMO` | `on` | agent | `on` or `off`. `on` skips the rule set scan of a request identical to one the active rule set already found clean. Paranoia level 1 only; repeated headers and multipart bodies are always scanned. Counted in `waf_scan_memo_hits_total`, `waf_scan_memo_misses_total` and `waf_scan_memo_stored_total`. `off` scans every request |
| `AGENT_ADMIN_LISTEN` | `:9444` | agent | Management listener with `/metrics` and the internal endpoints, mutual TLS |
| `AGENT_TENANT` | none, required | agent | Tenant label of the scope this agent serves |
| `AGENT_ENVIRONMENT` | none, required | agent | Environment label of the scope |
| `AGENT_SITE` | none, required | agent | Site label of the scope; a bundle of another site is refused |
| `AGENT_BOOTSTRAP` | unset | agent | `off` selects managed mode: no starter bundle, `503` until a policy arrives |
| `AGENT_BOOTSTRAP_BUNDLE` | `<SECRETS_DIR>/policy/starter.bundle.json` | agent | Signed starter bundle used outside managed mode |
| `AGENT_ORIGIN_URL` | none | agent | Origin address, required in managed mode; a bundle cannot change it. An `https` base address, or an `http` base address together with `AGENT_ORIGIN_TRUST=plain` |
| `AGENT_ORIGIN_SERVER_NAME` | none | agent | Name expected in the origin certificate in managed mode |
| `AGENT_ORIGIN_TRUST` | `installation` | agent | How the agent trusts the application. `installation`: https, certificate must chain to the installation root, the agent presents its client certificate. `system`: https, root certificates of the system (in the image; `SSL_CERT_FILE` and `SSL_CERT_DIR` select another store), no client certificate. `ca`: https, only the authority in `AGENT_ORIGIN_CA_FILE`, no client certificate. `plain`: `http` address, connections are refused unless the address is private or loopback. Any other value, an http address without `plain`, an https address with `plain`, or `AGENT_ORIGIN_SERVER_NAME` together with `plain` stop the agent at start. No value skips the verification |
| `AGENT_ORIGIN_CA_FILE` | none | agent | Absolute path of a PEM file with the authority that issued the application certificate. Required with `AGENT_ORIGIN_TRUST=ca` and refused with every other value |
| `AGENT_HEALTH_PATH` | `/readyz` | agent | Path used by the `healthcheck` command; `/healthz` while waiting for a policy in managed mode |
| `AGENT_NAME` | `agent`, for a join the host name | agent | Name shown in the panel |
| `AGENT_STATE_DIR` | `/var/lib/waf-agent` | agent | Identity, last verified policy, usage spool and quarantine |
| `AGENT_CONTROL_URL` | empty | agent | Agent listener of the control plane; empty runs the agent without a control plane |
| `AGENT_CONTROL_CA` | `<SECRETS_DIR>/control/ca.crt` | agent | Root certificate that verifies the control plane |
| `AGENT_CONTROL_SERVER_NAME` | host of `AGENT_CONTROL_URL` | agent | Name expected in the control plane certificate |
| `AGENT_LINK_INTERVAL` | `15s` | agent | Interval of heartbeat, policy and command rounds |
| `AGENT_ENROLL_CODE` | none | agent | Single-use enrollment code for `agent enroll` |
| `AGENT_ENROLL_CODE_FILE` | none | agent | File that holds the enrollment code |
| `AGENT_JOIN_TOKEN_FILE` | none | agent | File that holds a join token, read only while the agent has no valid identity |
| `AGENT_DEMO_ENROLL` | unset | agent | `1` lets the demo agents enroll with the local certificate; works only while the control plane runs with `CONTROL_DEMO=1` |
| `AGENT_REDIS_ADDR` | empty | agent | State store address; empty selects the in-memory store of a single agent |
| `AGENT_STATE_WAIT` | `0` | agent | How long a starting agent waits for the state store: `0` without limit, otherwise `1s` to `24h` and then a degraded start |
| `AGENT_SESSIONS` | on | agent | `off` disables the security session cookie |
| `AGENT_SESSION_KEY_FILE` | `<SECRETS_DIR>/session/hmac.key` | agent | Key that signs the security session |
| `AGENT_AUTOMATION` | unset | agent | `1` enables address automation in the environment |
| `AGENT_ENFORCE_TARGETS` | empty | agent | Authorised targets that can protect the same scope; empty produces no address restriction |
| `AGENT_PROTECTED_IPS` | empty | agent | Protected ranges; empty protects private, loopback and carrier NAT ranges, `default,<range>` adds to them |
| `AGENT_REVIEW_POLL` | `30s` | agent | How often the agent asks for its sampling settings of the background review |
| `AGENT_MODEL_DECISION` | `off` | agent | `observe` or `enforce` lets the decision model take part in the decision of requests with reviewed fields; see `docs/model-decision.md` |
| `AGENT_MODEL_DECISION_THRESHOLD` | `0.80` | agent | Score from which the model's answer refuses a request, 0.50 to 0.99 |
| `AGENT_MODEL_DECISION_SCOPE` | `allowed` | agent | `allowed` asks only for requests the local rules let through, `all` also for refused ones |
| `AGENT_MODEL_DECISION_TIMEOUT_MS` | `3000` | agent | Longest wait of one request for the model, 100 to 10000; afterwards the local decision stands |
| `AGENT_MODEL_DECISION_MAX_FIELDS` | `8` | agent | Reviewed fields asked per request, 1 to 8 |
| `AGENT_MODEL_DECISION_CONCURRENCY` | `32` | agent | Requests that may wait for the model at once, 1 to 256 |
| `AGENT_MODEL_DECISION_FIELDS` | `offered` | agent | `offered` asks the model only about fields the policy offers for review; `all` also offers every eligible string field of the path, query and body, never headers, sensitive names or multi-value fields; see `docs/model-decision.md` |
| `AGENT_MODEL_DECISION_LOG` | unset | agent | File for one JSON line per judged request, without values |
| `AGENT_UNSEEN_INTERVAL` | `60s` | agent | How often shapes of requests without a route are sent for route suggestions, `5s` to `1h`; `off` disables the collection |
| `AGENT_UNSEEN_QUEUE` | `1024` | agent | Bounded queue of requests without a route, 1 to 65536; a full queue drops and counts |
| `AGENT_UNSEEN_BATCH` | `500` | agent | Distinct method and path templates kept per interval, 1 to 500 |
| `AGENT_UPLOADS` | `on` | agent | `off` disables file processing; a route with files then answers `503` |
| `AGENT_IMAGE_TIMEOUT` | `15s` | agent | Time limit for one file, `100ms` to `2m` |
| `AGENT_IMAGE_MEMORY_MB` | `768` | agent | Memory limit of the image worker process, 32 to 16384 |
| `AGENT_IMAGE_CPU_SECONDS` | `10` | agent | CPU time limit of the image worker process, 1 to 600 |
| `AGENT_IMAGE_PARALLEL` | `2` | agent | Image workers at the same time, 1 to 64 |
| `AGENT_QUARANTINE_DIR` | `<AGENT_STATE_DIR>/quarantine` | agent | Directory for held uploads, absolute path, emptied at every start |
| `AGENT_QUARANTINE_JOBS` | `64` | agent | Held uploads at the same time, 1 to 4096 |
| `AGENT_QUARANTINE_MB` | `256` | agent | Total size of held uploads in MiB, 1 to 65536 |
| `AGENT_USAGE_SPOOL_BYTES` | `33554432` | agent | Size of the on-disk spool of minute records |
| `AGENT_USAGE_RETRY` | `5s` | agent | Retry interval for usage and event delivery |
| `AGENT_EVENT_QUEUE` | `4096` | agent | Bounded queue of refusal and observation records |
| `AGENT_EVENT_MAX_AGE` | `10m0s` | agent | Age after which an undelivered record is dropped and counted |
| `AGENT_EVENT_ALLOWED_PER_MILLION` | `0` | agent | Sampled share of allowed requests sent as records, for debugging |
| `AGENT_TEST_HOOKS` | unset | agent | `1` opens test-only endpoints; set by the test overlay only |
| `CONTROL_LISTEN` | `:8443` | control | Panel and management API listener |
| `CONTROL_AGENT_LISTEN` | `:8444` | control | Agent listener, client certificates |
| `CONTROL_HOOKS_LISTEN` | `:9443` | control | Test hook listener, opened only with `CONTROL_TEST_HOOKS=1` |
| `CONTROL_PUBLIC_URL` | empty | control | Address users reach the control plane at; the accepted origin |
| `CONTROL_LINK_URL` | `CONTROL_PUBLIC_URL` | control | `https` panel address used in every link a person opens in a browser: the setup link, e-mail verification, password reset, invitation and alert mails. The demo sets `https://localhost:8442`, the control profile `PANEL_PUBLIC_URL`, the Helm chart the first allowed origin |
| `CONTROL_ALLOWED_ORIGINS` | empty | control | Further accepted origins, for example the panel address |
| `CONTROL_TRUSTED_PROXIES` | empty | control | Ranges from which `X-Forwarded-For` is accepted |
| `CONTROL_ATTEMPT_SCALE` | `1` | control | Multiplier of the sign-in and sign-up attempt counters; raised by the test overlay only |
| `CONTROL_CANARY_AGENTS` | `1` | control | Agents that receive a version in the canary step, 1 to 1000 |
| `CONTROL_AGENT_RETENTION` | `7d` | control | How long an inactive agent record is kept: `24h` to `365d`, `off` disables the cleanup |
| `CONTROL_SIGNUP` | `closed` | control | `closed` or `open`. Closed: `POST /api/v1/auth/signup` answers 404 like an unknown route and the panel offers no registration; accounts come from the setup link and invitations. `open` is set by the demo and test Compose files only |
| `CONTROL_DEMO` | unset | control | `1` enables the demo site, local ownership verification and self-enrollment of the demo agents |
| `CONTROL_DEMO_HOSTS` | empty | control | Demo domain names; the first one becomes the demo site |
| `CONTROL_DEMO_AGENTS` | empty | control | Certificate names of the agents that may enroll in the demo |
| `CONTROL_DEMO_ORIGIN_URL` | `https://shop:8443` | control | Origin of the demo site |
| `CONTROL_DEMO_ORIGIN_SERVER_NAME` | `shop` | control | Name expected in the demo origin certificate |
| `CONTROL_TEST_HOOKS` | unset | control | `1` opens the test mailbox and other test endpoints; set by the test overlay only |
| `CONTROL_AI_MONTHLY_CAP_USD` | `0` | control | Installation ceiling for spending through the provider key file of the installation; `0` allows no call with that key. A connection set in the panel uses the organisation's own key and is bounded by the monthly cap of that organisation |
| `CONTROL_AI_WORKERS` | `2` | control | Background review workers, 1 to 16. The workers are shared by all organisations and serve them in turn; an organisation whose model endpoint answers slowly holds one worker while another organisation waits, so an installation with several organisations should keep at least 2 |
| `CONTROL_AI_RATE_SHARE` | `0.4` | control | Share of the provider's request limit this installation may use, greater than 0 and at most 1 |
| `CONTROL_AI_LEDGER_PATH` | `/var/lib/waf-control/ai-ledger.json` | control | Spending ledger of the installation key; touched only when a key file is configured |
| `CONTROL_AI_PANEL_CONNECTIONS` | empty | control | `off` forbids provider connections set in the panel on this installation: the panel refuses to store an address or a key (`PANEL_CONNECTIONS_FORBIDDEN`), connections stored earlier are not used, and only the installation key file can reach a provider. Empty or `on` allows them. Any other value stops the start. Set in `.env` (demo) or `.local/install/install.env` (`make install`); see [ai-review.md](ai-review.md) |
| `CONTROL_AI_ENDPOINT_ALLOW` | empty | control | Private addresses that a custom model endpoint set in the panel may use, as exact `host:port` entries, comma separated, for example a model hosted inside the operator's network. Empty refuses every loopback, private, link-local, unique-local and metadata address and every internal host name. The list holds for the whole installation, not for one organisation: every organisation's owner or admin can then send `POST` requests to a listed `host:port`, with any path and a key of its own, so on an installation shared by organisations that do not trust each other it should stay empty or name only endpoints that authenticate their callers. The address of an endpoint is not a secret (it is shown in the panel and written to the audit log) and must not carry a token in its path. An endpoint decides whatever it is asked: in the model decision mode it can refuse or pass every judged request of the organisation that selected it. Set in `.env` (demo) or `.local/install/install.env` (`make install`); see [ai-review.md](ai-review.md) |
| `CELERIS_KEY_FILE` | `celeris_api_key` in `SECRETS_DIR` | control | File the control plane reads the provider key of the installation from; a key an organisation stores in the panel takes precedence for that organisation |
| `CONTROL_ALERT_WEBHOOK_ALLOW` | empty | control | Private receiver addresses that are allowed as an exception, `host:port`, comma separated |
| `CONTROL_ALERT_INTERVAL` | `1m` | control | Evaluation interval of alert rules, whole seconds, `1s` to `1h` |
| `CONTROL_ALERT_POLL` | `5s` | control | Poll interval of the delivery queue, `100ms` to `1m` |
| `CONTROL_SIGNAL_LAG` | `2m` | control | Delay before a minute is evaluated, `1m` to `24h` |
| `CONTROL_SIGNAL_REFUSAL_WINDOW` | `10m` | control | Window of the refusal signals, `1m` to `24h` |
| `CONTROL_SIGNAL_GAP_AFTER` | `15m` | control | Age after which a missing minute record counts as a gap, `1s` to `24h` |
| `CONTROL_SIGNAL_SILENT_AFTER` | `10m` | control | Silence after which an agent counts as not reporting, `1m` to `24h` |
| `CONTROL_USAGE_REQUESTS_PER_MINUTE` | `6000` | control | Usage intake budget per organisation, 1 to 1000000 |
| `CONTROL_USAGE_IN_FLIGHT` | `8` | control | Concurrent usage deliveries per organisation, 1 to 1024 |
| `CONTROL_USAGE_STORED_ROWS` | `5000000` | control | Stored usage rows per organisation before intake answers `USAGE_STORAGE_FULL` |
| `CONTROL_USAGE_SETTLE` | `3m` | control | Time after which a range counts as settled for reconciliation, `1s` to `30m` |
| `CONTROL_CLICKHOUSE_URL` | (empty, sink disabled) | control | ClickHouse HTTP endpoint for the high-volume profile, e.g. `http://clickhouse:8123` |
| `CONTROL_CLICKHOUSE_DATABASE` | `waf_analytics` | control | ClickHouse database name |
| `PGHOST` | `postgres` | control | Database host |
| `PGDATABASE` | `waf` | control | Database name |
| `PGSUPERUSER` | `postgres` | control | Superuser that `control migrate` uses to create roles |
| `ADAPTER_LISTEN` | `:8443` | adapter | Client listener |
| `ADAPTER_DECISION_URLS` | none, required | adapter | Decision service addresses, comma separated, tried in order |
| `ADAPTER_DECISION_SERVER_NAME` | `agent` | adapter | Name expected in the decision service certificate |
| `ADAPTER_ORIGIN_URL` | none, required | adapter | Application address |
| `ADAPTER_ORIGIN_SERVER_NAME` | host of `ADAPTER_ORIGIN_URL` | adapter | Name expected in the application certificate |
| `ADAPTER_ROUTES` | `[]` | adapter | Route rules as a JSON array |
| `ADAPTER_METRICS_LISTEN` | `127.0.0.1:9100` | adapter | Plain HTTP listener of `/metrics` |
| `WORKER_TENANT` | none, required | worker | Tenant label of the scope the worker serves; must match the agents |
| `WORKER_ENVIRONMENT` | none, required | worker | Environment label of the scope |
| `WORKER_REDIS_ADDR` | none, required | worker | State store address |
| `WORKER_ID` | host name | worker | Identity in leases and logs |
| `WORKER_VAULT_DIR` | `<SECRETS_DIR>/vault` | worker | Directory of provider credential files, one file per reference name |
| `WORKER_EGRESS_ALLOW` | empty | worker | Hosts the worker may reach, comma separated |
| `WORKER_ALLOW_PRIVATE` | empty | worker | Private ranges that may be reached, for self-hosted products only |
| `WORKER_EXTRA_CA_FILE` | none | worker | Additional trusted root for self-hosted products |
| `WORKER_LIVE_WRITES` | unset | worker | `1` allows writes to provider firewalls; without it every action is a dry run |
| `WORKER_ENDPOINTS` | none | worker | JSON map of connector or provider to a local endpoint |
| `WORKER_ENDPOINTS_FILE` | none | worker | File with the same JSON map |
| `WORKER_FEED_LISTEN` | `:8447` | worker | Listener of the pull-list feed |
| `WORKER_FEED_URL` | empty | worker | Public base address of the feed |
| `WORKER_ADMIN_LISTEN` | `:9447` | worker | Management listener with `/metrics`, mutual TLS |
| `WORKER_OWNER` | `wafvox:<tenant>/<environment>` | worker | Ownership marker written to providers that support one |
| `WORKER_SCOPE_RECHECK` | `60s` | worker | How long a scope proof of a route-capable provider is cached |
| `WORKER_TEST_HOOKS` | unset | worker | `1` opens test-only endpoints; set by the test overlay only |
| `SETUP_DIR` | none, required | setup | Root of the secrets volume that `setup` writes |
| `SETUP_WITH_TEST` | unset | setup | `1` also generates the identities of the test overlay |
| `CELERIS_API_KEY` | empty | setup | Optional provider key; `setup generate` writes it to the control plane key file and removes the file when empty |
| `CONTROL_INTERNAL_URL` | none, required | web | Address of the control plane that the panel forwards `/api/*` and `/management/*` to |
| `TLS_CERT_FILE` | empty | web | Certificate of the panel listener |
| `TLS_KEY_FILE` | empty | web | Private key file of the panel listener |
| `PORT` | `3000` | web | Listener port of the panel server; the image sets its own value |
| `HOSTNAME` | set by the server | web | Bind address; written by `server.mjs`, not an operator setting |
| `NODE_ENV` | `production` | web | Written by `server.mjs`; `development` only relaxes the content security policy of the dev server |

`CELERIS_API_KEY` is the only setting whose value is a credential. It is read by the one-off `setup` container, which has no network, and never by a running service.

## Settings of the Compose files

These are not read by a binary. Docker Compose substitutes them into `docker-compose.yml` and `deploy/compose/test.yml`; the defaults are those of the files. Put them into `.env`.

| Setting | Default | Meaning |
|---|---|---|
| COMPOSE_PROJECT_NAME | `wafdemo`, the `name` of the Compose file | Project name; prefix of containers, networks and volumes |
| CONTROL_PORT, WEB_PORT, GATEWAY_PORT, NGINX_PORT, APACHE_PORT, ADAPTER_PORT, FEED_PORT | 8443, 8442, 9443, 9444, 9445, 9446, 9447 | Host ports, all bound to `127.0.0.1` |
| PANEL_SUBNET | `172.31.248.0/28` | Network between panel and control plane; also the trusted proxy range of the control plane |
| MESH_SUBNET, MESH_DYNAMIC_RANGE | `172.31.251.0/24`, `172.31.251.128/25` | Network between entry servers and agents |
| AGENT_MESH_ADDRESS, AGENT2_MESH_ADDRESS, AGENT_POOL_ADDRESS, AGENT2_POOL_ADDRESS | `172.31.251.11`, `172.31.251.12` | Fixed agent addresses and the names the entry servers resolve |
| CDN_SUBNET | `172.31.250.0/24` | Network of the trusted proxy test path |
| HOOKS_SUBNET, MODEL_SUBNET, SIM_SUBNET, LAB_MESH_ADDRESS | `172.31.246.0/28`, `172.31.247.0/28`, `172.31.249.0/24`, `172.31.251.13` | Networks and addresses of the test overlay |
| WAF_VERSION | `0.0.0-dev` | Version string built into the binaries |
| GO_IMAGE, NODE_IMAGE, RUNTIME_IMAGE, POSTGRES_IMAGE, VALKEY_IMAGE, NGINX_IMAGE, HTTPD_IMAGE, PLAYWRIGHT_IMAGE | pinned by tag and digest in `deploy/versions.env` | Base and service images |

## Settings of the installation started with make install

`scripts/install.sh` passes `.local/install/install.env` to Docker Compose for `deploy/compose/control.yml`, `deploy/compose/agent.yml` and `deploy/compose/install.yml`. The file is created from `deploy/compose/install.env.example` with mode 0600; the defaults below are those of the example. Steps and limits: [installation.md](installation.md).

| Setting | Default | Meaning |
|---|---|---|
| COMPOSE_PROJECT_NAME | `wafvox` | Project name of the installation; `wafdemo`, `waftools` and the project of the demo in the same working copy are refused |
| PUBLISH_ADDRESS | `127.0.0.1` | Host address the published ports bind to |
| WEB_PORT, CONTROL_PORT, ENTRY_PORT, GATEWAY_PORT, FEED_PORT | 7442, 7443, 7444, 7445, 7447 | Host ports of the panel, the control plane, the NGINX entry, the first agent and the feed |
| PANEL_PUBLIC_URL, CONTROL_PUBLIC_URL | `https://localhost:7442`, `https://localhost:7443` | Addresses people and browsers use for the panel and the control plane |
| PANEL_SUBNET, MESH_SUBNET, MESH_DYNAMIC_RANGE, AGENT_MESH_ADDRESS, AGENT2_MESH_ADDRESS | `172.31.240.0/28`, `172.31.241.0/24`, `172.31.241.128/25`, `172.31.241.11`, `172.31.241.12` | Fixed networks and agent addresses, different from those of the demo |
| WAF_TENANT, WAF_ENVIRONMENT, WAF_SITE | `main`, `production`, `site` | Labels the worker and the agents need at start; a managed agent takes its real scope from its enrolment |
| JOIN_TOKEN_DIR | `./.local/install/join` | Directory with the file `token` that `sh scripts/install.sh token` writes and the agents read |
| ORIGIN_URL, ORIGIN_SERVER_NAME | empty | Address of the application (`https://…`, or `http://…` with `ORIGIN_TRUST=plain`) and the name expected in its certificate; `make install-agent` stores the values given in its environment |
| ORIGIN_TRUST | `installation` | `installation`, `system`, `ca` or `plain`; passed to the agents as `AGENT_ORIGIN_TRUST` and stored by `make install-agent` |
| ORIGIN_CA_FILE | none | Only in the environment of `make install-agent` with `ORIGIN_TRUST=ca`: PEM file of your authority, copied to `ORIGIN_CA_DIR` |
| ORIGIN_CA_DIR, ORIGIN_CA_PATH | `./.local/install/origin-ca`, empty | Host directory mounted read-only at `/run/origin-ca` in the agents, and the path inside the agents that `make install-agent` sets to `/run/origin-ca/ca.crt` for `ORIGIN_TRUST=ca` |
| ENTRY_PUBLISH_ADDRESS, AGENT_PROXY_PORT, AGENT2_PROXY_PORT | `127.0.0.1`, 7448, 7449 | Host address and ports of the agent listeners for your own NGINX or Apache HTTP Server (mutual TLS, client certificate from `sh scripts/install.sh entry-files`) |
| CONTROL_AI_MONTHLY_CAP_USD, CONTROL_AI_ENDPOINT_ALLOW, CONTROL_AI_PANEL_CONNECTIONS | 0, empty, empty | Passed to the control plane as in the demo; all three are described with the control plane settings above |

## Settings of the operator scripts

| Setting | Read by | Meaning |
|---|---|---|
| INSTALL_ENV | `scripts/install.sh` | Settings file of the installation, default `.local/install/install.env`; the root certificate is written next to it under `pki/` |
| INSTALL_BUILD | `scripts/install.sh` | `0` skips the image build and uses the images `local/waf-*:dev` that exist on the host |
| BACKUP_RECIPIENT, BACKUP_RECIPIENTS_FILE | `scripts/backup.sh`, `scripts/upgrade.sh` | age public key or file of public keys the backup is written for |
| BACKUP_PASSPHRASE_FILE | `scripts/backup.sh`, `scripts/restore.sh`, `scripts/upgrade.sh`, `scripts/rollback.sh` | File with the passphrase of a gpg backup, not readable by group or others |
| BACKUP_IDENTITY_FILE | `scripts/restore.sh`, `scripts/upgrade.sh`, `scripts/rollback.sh` | age identity file that opens a backup |
| BACKUP_VOLUMES | `scripts/backup.sh` | Volumes stored next to the database, default `secrets agentstate agentstate2 workervault` |
| BENCH_PROFILES | `scripts/bench.sh` | Measurement profiles of the short local run |
| DRILL_TARGET, DRILL_FROM, DRILL_PROJECT, DRILL_DIR, DRILL_PORT_OFFSET, DRILL_NET, DRILL_PARK, DRILL_DISK_RESERVE_MB, DRILL_DISK_ASSUME_MB, DRILL_DOCKER_DISK, DRILL_EVENT_WAIT, DRILL_USAGE_WAIT, DRILL_AGENT_WAIT | `scripts/drill.sh` and its helper | Settings of the installation drill, see [upgrade-and-rollback.md](upgrade-and-rollback.md) |

## Not listed here

- `E2E_*` variables of `web/playwright.config.ts` and the browser tests, and the variables of the `tester` service (`GATEWAY_URL`, `CONTROL_URL` and similar): test code only.
- `SHOP_*` variables of the sample shop: demo origin only. `SHOP_HOOK_CLIENTS` names the certificates that may read the test hooks (default `tester`); the Compose stack adds `agent` so the connection test can read the origin test counter.
- Helm values of the scale profile: [scaling-and-resilience.md](scaling-and-resilience.md).
- Standard variables of the base images (`POSTGRES_*`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `GOFLAGS`).
