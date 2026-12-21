# Analytics

The Analytics screen (`/app/analytics`) and its management endpoints answer four questions for a chosen range, environment and site: how much traffic arrived and how it was decided, how that compares with the period before, where refusals came from, and which rules refused it. Every figure comes from data the control service stores; nothing is sampled, estimated or computed in the browser.

## Sources

| Figure | Source |
|---|---|
| Requests, outcomes, refusal rate, latency percentiles, sites, routes | the usage ledger (minute records the agents deliver, see [usage-and-alerts.md](usage-and-alerts.md)) |
| Refusal reasons, rule families, routes under attack, sources | the stored refusal records (`waf.events`, action other than `allow`) |

The ledger counts every request; refusal records can be dropped by a full agent queue or expire after the event retention (default 7 days). The two sources therefore agree only for closed ranges without dropped records; `POST /usage/reconcile` names the cause when they do not.

A **refusal** is a request refused by validation, a security rule, the policy or an active restriction (`blocked_validation + blocked_security + blocked_policy + blocked_restriction`). `unavailable` (the agent could not decide) is shown as its own outcome and is not a refusal. The **refusal rate** is refusals divided by requests.

## Endpoints

All endpoints are organisation routes under `/api/v1/orgs/{org}/analytics`, need `event.read`, follow the environment of an environment-bound member or key exactly as the traffic endpoints do (a bound member always sees its own environment, whatever `environment` asks for), and accept `from`, `to` (RFC 3339), optional `site` and `environment`. The range is aligned the way the traffic endpoints align it: without `step`, ranges up to 3 hours are counted per minute, up to 8 days per hour and longer ranges per day, and the answered `from`/`to` are the aligned bounds. Ranges are bounded: minute steps up to 24 hours, hour steps up to 31 days, everything else up to 400 days; route breakdowns and refusal tables up to 31 days.

| Endpoint | Content |
|---|---|
| `GET /breakdown?dimension=outcome` | One row per outcome (`allowed`, `observed`, `blocked_validation`, `blocked_security`, `blocked_policy`, `blocked_restriction`, `unavailable`) with its count and share. |
| `GET /breakdown?dimension=site` | One row per site: requests, refusals, refusal rate, share, each outcome count and total latency p50/p95/p99 from the ledger histograms. `limit` up to 500. |
| `GET /breakdown?dimension=route` | One row per site and route: requests, refusals, refusal rate, share and each outcome count. Route rows carry no latency because the ledger keeps no per-route histograms. `limit` up to 500, default 50. |
| `GET /series` | One point per step with every outcome count, requests, refusals, refusal rate and total latency percentiles. `step` of `minute`, `hour` or `day`; `compare=true` adds the previous period of the same length (`previous`) and `deltas` for requests, refusals, refusal rate, each outcome and latency p50/p95/p99: `current`, `previous`, `change` and `ratio` (`null` when the previous value is 0). |
| `GET /refusals/reason` | Refusal reason codes with their decision origin, refusals, share, the number of routes and rules involved, first and last time. |
| `GET /refusals/family` | Rule families (below) with refusals, share, routes, rules, the most frequent rule, and the list of ranges used for the mapping (`families`). |
| `GET /refusals/route` | Routes under attack, ordered by security refusals, then all refusals: security, validation, policy and restriction refusals and the number of rules. |
| `GET /refusals/source` | Client addresses ordered by refusals with the refusals per decision origin. `totals.sources` is the number of distinct addresses in the range. |

Breakdowns return `totals` and an `unlisted` row so that the listed rows plus `unlisted` always add up to the totals; route rows that are older than the kept minute records also end up in `unlisted`. Refusal tables return `totals`, `rows` (all groups in the range), `unlisted` refusals and `truncated`. Refusal tables accept `limit` up to 100, default 10.

Every row carries `filters`: the query parameters of the events screen (`from`, `to`, `site`, `route_id`, `reason`, `origin`, `action`, `client_address`) that list the records behind the row. Outcomes without refusal records (`observed`, `unavailable`) have no filters.

Every answer carries `state`: `settled` (the range ends at least `CONTROL_USAGE_SETTLE` before now), `open_gaps` (open ledger gaps in the range), `partial` (part of the range is older than the kept minute records, or for refusal tables older than the kept refusal records) with `data_from`, and `complete` when all three are fine.

Errors: `400 RANGE_INVALID`, `RANGE_TOO_LARGE`, `STEP_INVALID`, `DIMENSION_INVALID`, `LIMIT_INVALID`, `SITE_INVALID`, `ENVIRONMENT_INVALID`, `COMPARE_INVALID`, `FORMAT_INVALID`; `403 PERMISSION_DENIED`; `404 TABLE_UNKNOWN`.

### CSV

`format=csv` on `/breakdown` and `/refusals/{table}` returns the same rows as a CSV attachment (`text/csv`, `Cache-Control: no-store`). A CSV export needs `event.export` besides `event.read`, the same permission as the event export. Every cell goes through the event export's neutraliser: a cell that starts with `=`, `+`, `-`, `@`, a tab or a carriage return is prefixed with `'`, so no spreadsheet runs it as a formula. Breakdown CSV ends with the `unlisted` row.

### Client addresses

Addresses are shown as stored, exactly as the event list shows them to the same member; members already see full addresses in the event list, and only platform staff reading through a support grant see masked prefixes. A table of sources therefore discloses nothing the member could not read in the event list.

## Rule families

Security refusals of the OWASP Core Rule Set carry the rule identifier `crs-NNNNNN` (or a bare six-digit identifier). The family follows the rule range:

| Range | Family |
|---|---|
| 911, 920–922 | `protocol` (method, protocol enforcement and protocol attacks) |
| 913 | `scanner` |
| 930–931 | `file_path` (local and remote file inclusion, path traversal) |
| 932 | `command` (remote command execution) |
| 933 | `php` |
| 934 | `node` (Node.js and other generic injection) |
| 941 | `xss` |
| 942 | `sql_injection` |
| 943 | `session_fixation` |
| 944 | `java` |
| 949, 959, 980 | `anomaly` (anomaly score evaluation) |
| 950–956 | `data_leakage` |
| any other rule set range | `crs_other` |

Records without a rule set identifier are grouped by their decision origin: `validation` → `contract`, `active_restriction` → `restriction`, `security` (field rules of the policy such as a denied HTML tag, upload checks) → `security_other`, everything else → `policy`. The mapping is implemented once in Go (`usage.RuleFamily`) and once in SQL (`waf.rule_family`); a database test checks that both give the same family for every range.

## Speed

Long ranges are answered from hourly rollups kept by database triggers (migration `0016_analytics.sql`):

* `usage_site_hours` and `usage_route_hours` hold the sum of the minute rows of each hour. Inserts, updates and deletes of minute rows change them by the same amounts, so they always equal their minutes; a test compares both after ingest, a second stream in the same minute and a removed site.
* `refusal_hours` holds refusals per hour, site, route, decision origin, reason, rule and family; `refusal_source_hours` holds refusals per hour, site, client address and decision origin. A test compares every refusal table computed from the rollups with the same table computed from the records.

A query uses the rollups when its range starts and ends on a full hour and it asks for no minute step; shorter or minute-stepped ranges read the minute rows and records directly. Distinct counts that would need the full records (sources per reason or per route, routes per source) are not offered. Histogram cells are added by a PL/pgSQL function that replaced the earlier SQL function. Refusal queries raise `work_mem` to 32 MB inside their own transaction.

### Measured

Measured on 2026-12-19 in a single observed run of `go test -tags analyticsload -run TestAnalyticsLoad ./internal/control/usage/` against PostgreSQL 16.15 on the macOS arm64 development host (Homebrew build, default settings: `shared_buffers` 128 MB, `work_mem` 4 MB, two parallel workers per gather), not against the PostgreSQL 18 container of the product. The output of that run was not kept as a result file; the table below is its only record. The test is compiled only with the build tag `analyticsload`, so no gate run executes it. Each query was sent 20 times through the HTTP handler after one warm-up request; the times include the JSON or CSV encoding. The database also held the data of earlier load runs (99 organisations in all), which is how a large neighbour was present for the small organisation.

Dataset: a large organisation with 43,200 site minute rows (30 days, one site), 504,000 route minute rows (50 routes, 7 days) and 200,000 refusal and allowed records over 7 days, where each route draws from 3 of 7 reasons and client addresses come from a pool of 2,000 with a cubic skew towards a few heavy sources; a medium organisation with 10,080 site minute rows, 28,800 route minute rows and 20,000 records; a small organisation with 1,440 site minute rows, 4,320 route minute rows and 500 records. The table reports the large and the small organisation; it holds no row for the medium organisation.

| Organisation | Query | p50 ms | p95 ms | max ms | target p95 ms |
|---|---|---:|---:|---:|---:|
| large | breakdown route 1h | 3.7 | 10.7 | 17.2 | 150 |
| large | breakdown site 1h | 2.2 | 2.9 | 3.1 | 150 |
| large | breakdown outcome 1h | 1.4 | 2.2 | 2.7 | 150 |
| large | series minute compare 1h | 2.3 | 2.7 | 2.9 | 150 |
| large | series hour compare 1h | 1.2 | 1.4 | 1.4 | 150 |
| large | series day compare 1h | 1.7 | 2.1 | 2.3 | 150 |
| large | refusals reason 1h | 3.7 | 6.6 | 10.7 | 150 |
| large | refusals family 1h | 3.9 | 5.2 | 5.2 | 150 |
| large | refusals route 1h | 3.6 | 4.3 | 4.3 | 150 |
| large | refusals source 1h | 4.3 | 11.8 | 11.9 | 150 |
| large | breakdown route 24h | 2.1 | 2.4 | 4.7 | 150 |
| large | breakdown site 24h | 1.6 | 1.8 | 2.6 | 150 |
| large | breakdown outcome 24h | 1.1 | 1.2 | 1.3 | 150 |
| large | series minute compare 24h | 19.7 | 22.6 | 23.3 | 150 |
| large | series hour compare 24h | 1.4 | 1.6 | 1.7 | 150 |
| large | series day compare 24h | 1.8 | 2.0 | 2.0 | 150 |
| large | refusals reason 24h | 4.7 | 5.2 | 5.4 | 150 |
| large | refusals family 24h | 7.3 | 8.8 | 9.6 | 150 |
| large | refusals route 24h | 6.3 | 7.6 | 8.5 | 150 |
| large | refusals source 24h | 9.5 | 13.0 | 13.1 | 150 |
| large | breakdown route 7d | 5.9 | 7.5 | 8.6 | 150 |
| large | breakdown site 7d | 4.5 | 5.5 | 7.1 | 150 |
| large | breakdown outcome 7d | 2.3 | 3.1 | 3.7 | 150 |
| large | series hour compare 7d | 4.3 | 6.2 | 7.0 | 150 |
| large | series day compare 7d | 4.3 | 5.8 | 6.0 | 150 |
| large | refusals reason 7d | 30.9 | 33.7 | 37.0 | 150 |
| large | refusals family 7d | 40.9 | 42.4 | 45.0 | 150 |
| large | refusals route 7d | 32.0 | 35.5 | 36.1 | 150 |
| large | refusals source 7d | 38.8 | 41.1 | 42.2 | 150 |
| large | breakdown route 30d | 9.4 | 10.9 | 11.8 | 400 |
| large | breakdown site 30d | 11.5 | 13.0 | 13.9 | 400 |
| large | breakdown outcome 30d | 6.1 | 6.7 | 7.7 | 400 |
| large | series hour compare 30d | 6.3 | 7.0 | 7.2 | 400 |
| large | series day compare 30d | 7.3 | 9.1 | 12.0 | 400 |
| large | refusals reason 30d | 30.5 | 33.8 | 35.2 | 400 |
| large | refusals family 30d | 40.4 | 41.3 | 41.9 | 400 |
| large | refusals route 30d | 32.1 | 44.5 | 59.2 | 400 |
| large | refusals source 30d | 38.2 | 41.8 | 49.6 | 400 |
| large | csv breakdown route 7d | 5.7 | 6.2 | 6.5 | 150 |
| large | csv refusals source 7d | 35.5 | 41.5 | 47.5 | 150 |
| large | csv refusals family 30d | 41.1 | 50.0 | 54.5 | 400 |
| small | breakdown route 1h | 1.7 | 2.5 | 2.5 | 150 |
| small | breakdown site 1h | 2.5 | 3.5 | 5.0 | 150 |
| small | breakdown outcome 1h | 1.4 | 1.6 | 1.6 | 150 |
| small | series minute compare 1h | 2.1 | 2.9 | 3.0 | 150 |
| small | series hour compare 1h | 1.2 | 1.6 | 1.8 | 150 |
| small | series day compare 1h | 1.3 | 1.6 | 1.6 | 150 |
| small | refusals reason 1h | 1.1 | 1.2 | 1.3 | 150 |
| small | refusals family 1h | 1.0 | 1.2 | 1.2 | 150 |
| small | refusals route 1h | 1.5 | 3.2 | 3.2 | 150 |
| small | refusals source 1h | 1.2 | 1.3 | 1.3 | 150 |
| small | breakdown route 24h | 1.3 | 1.7 | 2.5 | 150 |
| small | breakdown site 24h | 1.5 | 2.5 | 2.5 | 150 |
| small | breakdown outcome 24h | 0.9 | 1.1 | 1.1 | 150 |
| small | series minute compare 24h | 12.0 | 16.7 | 17.0 | 150 |
| small | series hour compare 24h | 1.1 | 1.5 | 1.7 | 150 |
| small | series day compare 24h | 1.3 | 1.9 | 2.1 | 150 |
| small | refusals reason 24h | 2.0 | 2.4 | 2.5 | 150 |
| small | refusals family 24h | 2.4 | 3.8 | 4.3 | 150 |
| small | refusals route 24h | 1.9 | 2.4 | 2.7 | 150 |
| small | refusals source 24h | 1.7 | 2.2 | 2.2 | 150 |
| small | breakdown route 7d | 1.1 | 1.3 | 1.4 | 150 |
| small | breakdown site 7d | 1.3 | 1.5 | 1.6 | 150 |
| small | breakdown outcome 7d | 0.9 | 1.2 | 1.3 | 150 |
| small | series hour compare 7d | 1.4 | 1.7 | 1.8 | 150 |
| small | series day compare 7d | 1.3 | 1.5 | 1.5 | 150 |
| small | refusals reason 7d | 1.8 | 2.1 | 2.2 | 150 |
| small | refusals family 7d | 2.0 | 2.2 | 2.2 | 150 |
| small | refusals route 7d | 1.8 | 2.0 | 2.1 | 150 |
| small | refusals source 7d | 1.8 | 2.6 | 3.1 | 150 |
| small | breakdown route 30d | 1.3 | 1.5 | 1.6 | 400 |
| small | breakdown site 30d | 1.4 | 1.7 | 1.8 | 400 |
| small | breakdown outcome 30d | 0.8 | 1.0 | 1.2 | 400 |
| small | series hour compare 30d | 2.3 | 3.0 | 3.2 | 400 |
| small | series day compare 30d | 1.3 | 1.5 | 1.6 | 400 |
| small | refusals reason 30d | 1.6 | 1.7 | 1.8 | 400 |
| small | refusals family 30d | 1.7 | 2.0 | 2.1 | 400 |
| small | refusals route 30d | 1.7 | 2.3 | 2.4 | 400 |
| small | refusals source 30d | 1.5 | 1.8 | 1.9 | 400 |
| small | csv breakdown route 7d | 1.2 | 1.7 | 1.7 | 150 |
| small | csv refusals source 7d | 2.0 | 2.4 | 2.6 | 150 |
| small | csv refusals family 30d | 1.9 | 2.2 | 2.2 | 400 |

Every query met its target (p95 at most 150 ms up to 7 days, at most 400 ms for 30 days). The small organisation's figures stay at a few milliseconds while the large organisation's rows share the same tables. Before the hourly rollups and the PL/pgSQL histogram addition, the first run (the same ledger rows; records with reasons and addresses spread evenly instead of the skew above) measured, for example, a p95 of 2,282 ms for the 30-day site breakdown and 663 ms for the 7-day reason table of the large organisation.

The plans of every 7-day and 30-day query of the large organisation were read with `EXPLAIN (ANALYZE, BUFFERS)` during the same run; they were not kept as a file. In them every large table was reached through an index on `(org_id, time)`; the remaining sequential scans were on `usage_settings` and `usage_gaps`, which held no rows for the organisation, and on `usage_site_hours`, whose 721 rows of the organisation were most of the table.

## Panel

`/app/analytics` uses the workspace range (presets and custom) and environment, a site filter, a chart step (automatic, or minute/hour/day where the range allows it) and a comparison switch; the filters live in the address bar. It shows tiles with requests, refusals, refusal rate and latency p95 with the change against the previous period, a stacked chart of requests by outcome, a refusal-rate chart (with the previous period when comparison is on) and a latency percentile chart, and tables for outcomes, sites, routes, refusal reasons, rule families, routes under attack and sources. Every chart has a table alternative, every table sorts by any column with the keyboard and announces the order, every row links to the events screen with the row's filters, and a member with `event.export` gets a CSV download per table. A provisional notice appears when the ledger state is not complete.

The screen sends one request per chart group and per table: one series request feeds the tiles and the three charts, three breakdown requests and four refusal-table requests feed the tables. Filter changes are collected for 400 ms and only the last combination is requested; the comparison switch and the step only reload the series. Requests run only when the filters settle or the refresh button is pressed; the screen does not poll.
