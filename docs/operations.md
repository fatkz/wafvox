# Operations

Day-to-day operation of the Docker Compose installation. Installation is in [installation.md](installation.md), settings in [configuration.md](configuration.md), upgrades in [upgrade-and-rollback.md](upgrade-and-rollback.md), backups in [backup-and-restore.md](backup-and-restore.md), problem reports in [support.md](support.md). The Kubernetes profile is in [scaling-and-resilience.md](scaling-and-resilience.md).

Commands in this document were written from the code and the Compose files. Those that need a running installation were not executed in the work that produced the document.

## Daily checks

| Check | Command | Expected |
|---|---|---|
| Every service is running and healthy | `sh scripts/stack.sh ps` | state `running`, health `healthy` for every service |
| The request path allows and blocks | `make smoke` | valid search 200 and origin +1, invalid page 400 and +0, security rejection 403 and +0 |
| The control plane answers | `curl --cacert .local/pki/ca.crt https://localhost:8443/healthz` | `{"status":"ok",...}` with the product name and version |
| The control plane reaches the database | `curl --cacert .local/pki/ca.crt https://localhost:8443/readyz` | 200; 503 while the database cannot be reached |
| Agents are connected | panel, agent list | every agent active with a recent heartbeat, health not `degraded` |
| Installation-wide health | panel, service health, or `GET /api/v1/platform/health` | migrations complete, no agent silent or close to certificate expiry, alert deliveries and usage intake not failing |
| Usage records arrive | `GET /api/v1/orgs/{org}/usage/gaps` or the usage view of the panel | no open gap, see [usage-and-alerts.md](usage-and-alerts.md) |
| External actions are not stuck | panel, firewall integrations, or `GET /management/v1/enforcement/status` | no overdue removals, queue age small |
| Last backup exists and left the host | listing of `.local/backups/` and of the off-site copy | a directory of today without the `.partial` suffix |
| Disk space of the Docker host | `docker system df` | room for images, volumes and logs |

`make smoke` starts a one-off test container and compiles the test on its first run; it reads the origin counter, so it proves that blocked requests did not reach the application.

## Health endpoints

| Component | Endpoint | Meaning |
|---|---|---|
| agent, control, adapter, worker | `/healthz` on `HEALTH_LISTEN` (default `127.0.0.1:8081`, inside the container) | the process is alive |
| agent, control, adapter, worker | `/readyz` on `HEALTH_LISTEN` | ready to serve: the control plane reaches the database, the worker reaches the state store, the agent holds a verified policy and has loaded the state store |
| control | `/healthz` and `/readyz` on the public listener (host port `CONTROL_PORT`) | same, reachable from the host |
| every Go binary | `<binary> healthcheck` | probes its own `/readyz` (the agent: `AGENT_HEALTH_PATH`); used by the container health checks |
| web | `node server.mjs healthcheck` | used by the container health check |
| nginx, apache | `http://127.0.0.1:8080/healthz` inside the container | the entry server is up |
| shop | `/healthz` | demo origin |

The health endpoints carry no data. `HEALTH_LISTEN` binds the loopback address of the container; nothing is published for it.

`GET /api/v1/platform/health` on the control plane is a different thing: installation-wide counts for platform staff, with the sections `organizations`, `agents`, `migrations`, `alert_deliveries`, `usage`, `review` and `build`. It needs a staff account with multi-factor sign-in and a recent sign-in, see [management-api.md](management-api.md) and [accounts.md](accounts.md). A staff account is assigned on the server with `sh scripts/compose.sh run --rm --no-deps control staff <e-mail> operator`.

## Metrics

Metrics are text in the Prometheus exposition format. There is no metrics endpoint on the control plane.

| Component | Where | Access |
|---|---|---|
| agent | `GET /metrics` on the management listener (`AGENT_ADMIN_LISTEN`, `:9444`) | mutual TLS on the internal network; no host port |
| worker | `GET /metrics` on the management listener (`WORKER_ADMIN_LISTEN`, `:9447`) | mutual TLS on the internal network; no host port |
| adapter | `GET /metrics` on `ADAPTER_METRICS_LISTEN` (`127.0.0.1:9100`, inside the container) | plain HTTP on the loopback address of the container |

Names, read from `cmd/agent`, `cmd/worker`, `cmd/adapter`, `internal/gateway`, `internal/usage` and `internal/telemetry` on 2026-12-18:

| Area | Metrics |
|---|---|
| Requests and decisions | `waf_requests_total`, `waf_request_duration_seconds`, `waf_engine_duration_seconds`, `waf_overhead_duration_seconds`, `waf_upstream_duration_seconds`, `waf_upstream_failures_total`, `waf_inflight_requests`, `waf_inflight_limit`, `waf_overload_refused_total`, `waf_unready_requests_total`, `waf_misdirected_requests_total`, `waf_response_checks_total`, `waf_shadow_decisions_total`, `waf_scan_memo_hits_total`, `waf_scan_memo_misses_total`, `waf_scan_memo_stored_total` |
| Policy | `waf_policy_info`, `waf_shadow_policy_info` |
| Enforcement | `waf_enforcement_events_total`, `waf_enforcement_incidents_opened_total`, `waf_enforcement_restrictions_created_total`, `waf_enforcement_reviews_opened_total`, `waf_enforcement_jobs_planned_total`, `waf_enforcement_external_actions_planned_total`, `waf_enforcement_store_errors_total`, `waf_enforcement_restriction_propagation_seconds`, `waf_enforcement_revocation_propagation_seconds` |
| State store gate | `waf_state_store_configured`, `waf_state_store_loaded`, `waf_state_store_up`, `waf_state_store_degraded`, `waf_state_store_wait_seconds`, `waf_state_store_load_failures_total` |
| Decision service | `waf_api_requests_total`, `waf_api_replays_total` |
| Usage records | `waf_usage_minutes_total`, `waf_usage_send_failures_total`, `waf_usage_spool_bytes`, `waf_usage_spool_pending_minutes`, `waf_usage_spool_dropped_bytes_total`, `waf_usage_unclean_starts_total`, `waf_usage_identity_changes_total` |
| Refusal and observation records | `waf_events_total`, `waf_event_queue_depth`, `waf_event_send_failures_total` |
| Uploads | `waf_upload_files_total`, `waf_upload_jobs_total`, `waf_upload_held_jobs` |
| Background review | `waf_review_samples_total`, `waf_review_sampling_active` |
| Agent join | `waf_agent_join_attempts_total`, `waf_agent_join_refusals_total` |
| Agent process | `process_cpu_seconds_total`, `process_resident_memory_bytes` |
| Worker | `waf_worker_queue_depth`, `waf_worker_oldest_job_age_seconds`, `waf_worker_pending_adds`, `waf_worker_pending_removals`, `waf_worker_pending_verifications`, `waf_worker_overdue_removals`, `waf_worker_paused_connectors`, `waf_worker_halted`, `waf_worker_live_writes` |
| Adapter | `waf_adapter_requests_total`, `waf_adapter_allowed_total`, `waf_adapter_blocked_total`, `waf_adapter_local_blocks_total`, `waf_adapter_decision_failures_total`, `waf_adapter_degraded_total`, `waf_adapter_fail_closed_total`, `waf_adapter_rate_limited_total`, `waf_adapter_response_held_total`, `waf_adapter_response_unchecked_total`, `waf_adapter_outcome_sent_total`, `waf_adapter_outcome_rejected_total`, `waf_adapter_outcome_dropped_total` |

The duration metrics are histograms and also appear with the `_bucket` and `_count` suffixes. What the usage and record metrics mean is explained in [usage-and-alerts.md](usage-and-alerts.md), the state store gate in [scaling-and-resilience.md](scaling-and-resilience.md), the review metrics in [ai-review.md](ai-review.md), and how the duration and process metrics are used for measurements in [performance.md](performance.md).

What to watch first: `waf_state_store_up` at 0, `waf_unready_requests_total` growing, `waf_upstream_failures_total` growing, `waf_usage_spool_dropped_bytes_total` above 0, `waf_usage_spool_pending_minutes` growing, `waf_event_queue_depth` close to `AGENT_EVENT_QUEUE`, `waf_worker_overdue_removals` above 0, `waf_worker_oldest_job_age_seconds` growing, `waf_adapter_fail_closed_total` growing. No alert thresholds are shipped; the alert rules of the control plane are described in [usage-and-alerts.md](usage-and-alerts.md).

The Compose installation ships no scraper. A scraper for the agent or the worker needs a client certificate that the management listener accepts; in the development stack the stage tests and `cmd/loadgen` read the metrics with the test identity.

## Logs

Every service writes to standard output and standard error of its container. No service writes a log file into a volume.

```
sh scripts/compose.sh logs --since 1h control
sh scripts/compose.sh logs --no-color --timestamps --tail 400 agent agent2
```

Where the lines are stored and how long they are kept is decided by the logging driver of the Docker daemon; with the default `json-file` driver they are under the Docker data directory of the host and are not rotated unless the daemon is configured to do so (`max-size`, `max-file`). The Compose file sets no logging options.

Logs carry request identifiers (`req_...`), route identifiers and reason codes. They are designed to carry no request content, no secret and no key material; `tests/stage01/host/test_install.py` checks the service logs for key material. Setup links are printed only to the terminal of the operator.

The audit log and the refusal records are rows in the database, not log lines: `GET /api/v1/orgs/{org}/audit`, `GET /api/v1/orgs/{org}/events`.

## Certificates

| Certificate | Lifetime | Renewal |
|---|---|---|
| Local root certificate | 10 years | none in this version; replacing it means a new installation of the secrets volume and new trust on every client |
| Service certificates issued by the local root (control plane, agents' listeners, entry servers, adapter, worker, panel, shop) | 825 days | `setup generate`, which runs at every `make up`, issues a new one when the old one expires within 30 days or its names changed. A service reads its certificate at start: restart the service afterwards |
| Agent identity certificates issued by the control plane | 30 days | automatic: the agent renews after two thirds of the lifetime with `POST /agent/v1/renew`. An agent that was offline past the expiry enrolls or joins again, see [agent-enrollment.md](agent-enrollment.md) |
| Provider credentials in the worker vault | set by the provider | the operator replaces the file |

A routine that keeps the service certificates valid: run `make up` at least once a month and restart, one at a time, the services whose certificate was reissued.

```
sh scripts/compose.sh restart agent2
sh scripts/compose.sh restart agent
```

To read an expiry date from the host, when `openssl` is installed:

```
openssl x509 -noout -enddate -in .local/pki/ca.crt
openssl s_client -connect localhost:8443 -CAfile .local/pki/ca.crt </dev/null 2>/dev/null | openssl x509 -noout -enddate
```

Not proven by experiment: renewal of a service certificate under traffic, and what a client sees while a single agent restarts on the direct port.

## Backup schedule

What a backup holds, how it is encrypted and how a restore works is in [backup-and-restore.md](backup-and-restore.md). `scripts/backup.sh` has no scheduler and deletes nothing; the schedule is the operator's.

| When | What |
|---|---|
| Daily, from a host timer | `BACKUP_RECIPIENT=age1... sh scripts/backup.sh --output /mnt/backups`, then copy the new directory off the host |
| Before every upgrade | nothing to do: `scripts/upgrade.sh` takes and verifies its own backup |
| After a change of provider credentials or agent enrollment | an extra backup, because the worker vault and the agent volumes are part of it |
| Monthly | a restore into a disposable installation, following "First real run" in [backup-and-restore.md](backup-and-restore.md) |
| By retention policy of the operator | delete old backup directories by hand or with your own job |

Keep the key or passphrase off the host.

The three sections below give the steps of the operator. The full table of what each lost component affects is "Behaviour when a component is lost" in [scaling-and-resilience.md](scaling-and-resilience.md).

## When the control plane is down

Effect: none on traffic. Agents keep deciding with the verified policy they hold, restrictions keep being applied, usage records are spooled on the agents (`AGENT_USAGE_SPOOL_BYTES`) and refusal records wait in a bounded queue. No policy change, no enrollment, no join, no certificate renewal, no operator command, no panel.

1. `sh scripts/stack.sh ps` and `sh scripts/compose.sh logs --tail 200 control`.
2. If the database is the cause, continue below. Otherwise `sh scripts/compose.sh up -d --wait control`.
3. After it is back: agents reconnect within their link interval (`AGENT_LINK_INTERVAL`, 15 seconds). Check the agent list, then `waf_usage_spool_pending_minutes` falling to 0 and `waf_usage_spool_dropped_bytes_total` unchanged.
4. If it was down for more than 10 days, check agent certificates. An agent renews after 20 of the 30 days, so a certificate can expire 10 days into an outage; such an agent must enroll or join again.

## When the database is down

Effect: none on traffic. The control plane is not ready (`/readyz` answers 503), the panel answers 503 for API calls. Everything listed for a stopped control plane applies.

1. `sh scripts/compose.sh logs --tail 200 postgres` and the free space of the Docker host.
2. `sh scripts/compose.sh up -d --wait postgres`. The control plane reconnects by itself.
3. If the data directory is damaged: restore from the last backup with `scripts/restore.sh --overwrite`, which stops the whole installation including the agents; read "What a restore does not bring back" in [backup-and-restore.md](backup-and-restore.md) first.
4. Never delete the `pgdata` volume to get the service to start.

## When the state store is down

Effect on traffic: allow and block decisions continue on agents that were ready. Restrictions already in memory keep being applied. New rejections are still blocked and cannot be counted (`STORE_UNAVAILABLE`), so no new restriction is created. The decision service on port 8445 answers 503 because it cannot guarantee replay protection, which makes the server adapter apply its failure policy. The worker becomes not ready and external actions wait. An agent that starts during the outage stays not ready until the store answers, unless `AGENT_STATE_WAIT` is set.

1. `sh scripts/compose.sh logs --tail 200 redis`; `waf_state_store_up` is 0 on the agents and the heartbeat reports health `degraded`.
2. `sh scripts/compose.sh up -d --wait redis`. Agents and the worker reconnect by themselves; do not restart agents while the store is down.
3. If the data of the store is lost, all active restrictions, queues and ledgers are gone and entries already written to provider firewalls are no longer tracked: restore from backup, or check the provider consoles by hand.

## When the state store is full

The store refuses writes at its `maxmemory` and never evicts, so that a restriction cannot be pushed out by other data. The effect is the same as a store that is down for everything that writes: the decision service answers `503 STORE_UNAVAILABLE` and new rejections cannot be counted; `waf_state_store_up` stays 1 because reads still work. The store log and `INFO errorstats` show `OOM` errors.

1. Compare `used_memory` with `maxmemory`:

   ```
   sh scripts/compose.sh exec -T --user 999:1000 redis sh -c 'REDISCLI_AUTH=$(sed -n "s/^requirepass //p" /run/secrets/waf/auth.conf) valkey-cli -h 127.0.0.1 --no-auth-warning INFO memory'
   ```
2. Raise `maxmemory` in `deploy/valkey/valkey.conf` and restart the store. The decision service path needs about 1.3 MB per request per second ([decision-api.md](decision-api.md)); rejections need about 160 bytes each for 48 hours.
3. Do not delete keys by hand: restrictions, queues and ledgers live in the same store.

## When an agent refuses requests with 503 under load

`waf_overload_refused_total` grows and `waf_inflight_requests` sits at `waf_inflight_limit`: more requests are open than `AGENT_MAX_INFLIGHT` allows, because the agent has no processor time left or the origin answers slowly. The refusal protects the requests that are already open. Add agents or processors, or find out why the origin is slow; raise the limit only when the open requests are waiting for a slow origin and the agent has idle processors.

## When an agent is down

The entry servers send traffic to the other agent. The direct agent port has one agent only. `sh scripts/compose.sh up -d --wait agent`; an agent reads the active restrictions before it accepts its first request.

## When nothing helps

Collect a support bundle and open a problem report as described in [support.md](support.md). To return to the state before an upgrade, see [upgrade-and-rollback.md](upgrade-and-rollback.md).
