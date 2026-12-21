# High-volume data profile

## Overview

The high-volume profile adds a durable on-disk queue and a ClickHouse sink to the control plane. Masked events and minute summaries flow from the existing PostgreSQL intake through a bounded queue to ClickHouse, where ReplacingMergeTree engines make re-delivery idempotent by event id. The profile is selected by setting `CONTROL_CLICKHOUSE_URL`; without this variable the control plane behaves exactly as the demo profile.

## Architecture

```
Agent --> control plane --> PostgreSQL  (ledger, always)
                       \-> on-disk queue --> ClickHouse  (analytics, when enabled)
```

The on-disk queue sits between intake and ClickHouse so that a stalled or offline ClickHouse instance never makes incoming requests wait. The queue is bounded in memory and disk; when full, new analytics records are dropped and an alert is raised. The request path and PostgreSQL writes are never blocked.

## Queue guarantees

- **Bounded memory and disk**: configurable caps; when either is reached, new records are refused and the `dropping` alert fires. Intake continues.
- **Explicit delivery acknowledgement**: a batch is acknowledged only after ClickHouse confirms an HTTP 200 response.
- **Retry with backoff**: transient failures (network, ClickHouse restart) are retried with exponential backoff between `RetryMin` and `RetryMax`.
- **De-duplication by event id**: a ring buffer of recent IDs prevents the same record from being queued twice within a window. ClickHouse's ReplacingMergeTree deduplicates on the primary key across deliveries.
- **Late record correction**: records arriving after `LateAfter` are flagged `late = 1`. ClickHouse keeps the latest version by `received_at`.
- **Dead-letter queue**: records that ClickHouse permanently refuses (bad schema, type error) are written to a local JSONL file with a counter and an `dead_letter` alert.
- **Stall detection**: if no progress is made for `StallAfter`, a `stalled` alert fires and the sink state changes to `stalled`. When delivery resumes, a `recovered` alert fires.

## ClickHouse tables

Two tables in a dedicated database:

| Table | Engine | Order key | Partition | TTL |
|---|---|---|---|---|
| `events` | ReplacingMergeTree(received_at) | (org_id, site_id, at, event_id) | toYYYYMM(at) | configurable days |
| `usage_minutes` | ReplacingMergeTree(received_at) | (org_id, site_id, minute, agent_id, epoch, seq) | toYYYYMM(minute) | configurable days |

Both tables carry `org_id` as the first column in the ORDER BY key for tenant-scoped queries. Client addresses are masked to /24 (IPv4) or /48 (IPv6) before they leave the control plane.

## Accounts

The schema step creates two ClickHouse accounts:

- **writer** (insert-only): can INSERT into the two tables but cannot SELECT.
- **reader**: can SELECT on the analytics database.

Passwords are stored as SHA-256 hashes; the plaintext is passed to the control plane as a secret file.

## Schema creation

Schema creation is an explicit, repeatable step. The `ApplySchema` function runs `CREATE TABLE IF NOT EXISTS` and `CREATE USER IF NOT EXISTS` statements so it is safe to run on every deploy.

## Reconciliation

A reconciliation check compares counts per organisation and day between the PostgreSQL ledger and ClickHouse. The `Reconcile` function returns a report with the number of missing and extra records per stream, so loss is visible.

## Panel read path

In this profile the panel continues to read from PostgreSQL. The ClickHouse tables serve as a scalable analytics store for external tools and dashboards. A read path from the panel to ClickHouse is not built in this revision.

## Helm deployment

The high-volume profile (`deploy/helm/wafvox/profiles/high-volume.yaml`) sets `clickhouse.enabled: true` with an external ClickHouse endpoint. The control plane container receives `CONTROL_CLICKHOUSE_URL` and `CONTROL_CLICKHOUSE_DATABASE` environment variables and mounts the ClickHouse password from a Kubernetes Secret.

The chart does not deploy ClickHouse itself; it assumes an external instance.

## Compose file

`deploy/compose/high-volume.yml` runs ClickHouse for local development and testing. It is a separate project (`wafhv`) and does not interfere with the demo stack (`wafdemo`).

## Configuration

| Variable | Default | Description |
|---|---|---|
| `CONTROL_CLICKHOUSE_URL` | (empty, sink disabled) | ClickHouse HTTP endpoint, e.g. `http://clickhouse:8123` |
| `CONTROL_CLICKHOUSE_DATABASE` | `waf_analytics` | Target database name |

The ClickHouse password is read from the secret file `clickhouse_password` in the secrets directory.

## Not proven by experiment

- Delivery at sustained high volume (thousands of events per second over hours).
- ClickHouse cluster replication or sharding.
- Panel reading directly from ClickHouse.
- The Compose high-volume profile running alongside the full demo stack.
