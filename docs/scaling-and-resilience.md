# Scaling and resilience

This document describes the scale profile: the Helm chart in `deploy/helm/wafvox`, what state the components share, how each component behaves when another one is lost, how to size the agent pool, and what has not been proven yet.

Status of the evidence, stated once and plainly:

- The chart renders, passes `helm lint --strict` and is checked by `tests/stage15/host/test_chart.py` for the default values and the three profiles. The rendered manifests were validated once against the Kubernetes 1.31 API schemas.
- The chart has **not** been installed on a cluster in this repository. No pod of this chart has been started, no rolling update, no autoscaling event and no loss of a component has been observed on Kubernetes. Every sentence below that describes cluster behaviour is a design statement derived from the manifests and from the code of the binaries, not a measurement.
- No availability figure, capacity figure or recovery time is claimed. The numbers in the values files are starting points.

## Components of the scale profile

| Component | Workload | Listeners (verified in code) | Probes | Notes |
|---|---|---|---|---|
| Agent (data plane) | Deployment, two replicas or more, optional StatefulSet | 8443 data, 8444 proxy entry with mutual TLS, 8445 decision service, 9444 management and metrics with mutual TLS, 8081 health | startup and liveness `GET /healthz`, readiness `GET /readyz` on 8081 | `/readyz` answers 200 only while the agent holds a verified policy and, when a state store is configured, after the first load of restrictions and session revocations; see "Readiness of an agent" |
| Control plane | Deployment, own Service | 8443 management API, 8444 agent listener, 8081 health | same paths; `/readyz` pings PostgreSQL | Migrations run as a Job before the Deployment exists (`migrations.mode: hook`) |
| Worker | Deployment | 8447 list feed, 9447 management and metrics with mutual TLS, 8081 health | same paths; `/readyz` pings the state store | The only pod that holds provider credentials |
| Panel | Deployment | 8443 HTTPS | `GET /login` over HTTPS | Forwards `/api/*` and `/management/*` to the control plane |
| PostgreSQL | external by default | 5432 | | Optional single replica StatefulSet, demo only |
| Valkey (state store) | external by default | 6379 | | Optional single replica StatefulSet, demo only |

The health listener of the Go binaries binds `127.0.0.1:8081` by default. The chart sets `HEALTH_LISTEN=:8081` so that the kubelet can probe it. The health endpoints carry no data; the NetworkPolicies do not open the port to other pods.

All product containers run as user 65532 with a read-only root file system, no capabilities, no privilege escalation and the `RuntimeDefault` seccomp profile. ServiceAccounts and pods do not mount an API token; no component talks to the Kubernetes API.

The chart needs Kubernetes 1.30 or later because the images contain no shell and the connection drain uses the `sleep` action of the pre-stop hook.

## Shared and local state

| State | Where | Shared by | Lost when |
|---|---|---|---|
| Accounts, sites, agents, policy versions, audit, connector versions | PostgreSQL | control plane replicas | the database is lost; see [backup-and-restore.md](backup-and-restore.md) |
| Counters, active restrictions, session revocations, decision replay records, outcome queue | Valkey | every agent of a tenant and environment | the state store is lost; writes are flushed to disk once per second |
| External action plans, connector registry, per-account lanes, membership ledger, list feed versions | Valkey | agents and workers | the state store is lost |
| Upload job records | Valkey | every agent of the site | the state store is lost |
| Active policy snapshot, restriction table, revocation list | memory of each agent | nobody | the pod stops; rebuilt from the state directory and the state store at start |
| Agent identity (key, certificate), last verified policy bundle, sequence number | state directory of each agent, `/var/lib/waf-agent` | nobody | the state volume is deleted |
| Held uploads (quarantine) | state directory of each agent | nobody; the directory is emptied at every start | the agent restarts; the jobs are reported as expired |
| Provider credentials | worker vault, in memory of the worker pod | workers only | never stored by the chart; copied from an existing Secret at pod start |

The request path of an agent makes no call to PostgreSQL, to the control plane or, for the allow and block decision itself, to the state store. Restrictions are held in memory and refreshed by publication and every two seconds. The propagation latency between agents is measured with `waf_enforcement_restriction_propagation_seconds` and `waf_enforcement_revocation_propagation_seconds`; the specification target is p99 at most one second locally.

An accepted write to the origin is processed at most once: the agent that received the request forwards it and the origin is responsible for idempotency. Stage 15 measures the queue depth, 503 count, lost count and recovery time during agent loss and rolling restart to verify the at-most-once guarantee.

## Secrets and certificates

The chart creates no Secret and contains no key material. It mounts existing Secrets and projects them into the directory layout that `cmd/setup` writes under `/run/secrets/waf`. One Secret corresponds to one directory of that layout and its keys are the file names. `<name>` is the release full name; every Secret name can be overridden in the values.

| Secret (default name) | Keys | Mounted as | Used by |
|---|---|---|---|
| `<name>-agent-gateway` | `tls.crt`, `tls.key`, `ca.crt` | `gateway/` | agents: server certificate of all listeners; `ca.crt` verifies proxy, management and decision clients |
| `<name>-agent-origin` | `tls.crt`, `tls.key`, `ca.crt` | `origin/` | agents: client certificate towards the origin; `ca.crt` verifies the origin |
| `<name>-agent-control` | `ca.crt` | `control/` | agents: root that verifies the control plane |
| `<name>-agent-session` | `hmac.key` | `session/` | agents: session token key, identical on every agent |
| `<name>-agent-policy` | `signing.pub`, and `starter.bundle.json` when `agents.policy.source` is `bundle` | `policy/` | agents: policy verification key |
| `<name>-state` | `redis_password` | `state/` | agents and worker |
| `<name>-control-tls` | `tls.crt`, `tls.key` | flat | control plane, both listeners |
| `<name>-control` | `app_password`, `policy_signing.key`, `mfa.key`, `agent_ca.crt`, `agent_ca.key` | flat | control plane |
| `<name>-migrate` | `superuser_password`, `owner_password`, `app_password` | flat | migration Job only |
| `<name>-worker-server` | `tls.crt`, `tls.key`, `ca.crt` | `server/` | worker listeners |
| `worker.vault.existingSecret` (optional, no default) | one key per secret reference name | `/var/lib/waf-worker/vault` | worker only |
| `<name>-web` | `tls.crt`, `tls.key`, `ca.crt` | flat | panel; `ca.crt` verifies the control plane |
| `<name>-postgres` (demo store only) | `superuser_password` | flat | in-cluster PostgreSQL |
| `<name>-valkey` (demo store only) | `auth.conf` containing one `requirepass` line | flat | in-cluster Valkey |
| `agents.enrollment.existingSecret` (optional) | `code` | `/run/enroll/code` | `agent enroll` |
| `agents.join.existingSecret` (optional) | `agents.join.key`, default `token` | `/run/join/token`, announced to the agent as `AGENT_JOIN_TOKEN_FILE` | `agent serve`, only while the pod has no valid identity |

Requirements that come from the code:

- Database role passwords must match `^[A-Za-z0-9_-]{24,128}$`; the migration command refuses anything else.
- `mfa.key` must hold at least 32 characters.
- `policy_signing.key` and `signing.pub` use the encoding of `internal/policy`. The supported way to produce them, the agent certificate authority and the starter bundle is `setup generate`; the chart cannot generate them.
- The two management listeners (agent 9444, worker 9447) accept only client certificates with the common name `control` or `tester`. A metrics scraper needs such a certificate. This is fixed in the binaries.
- Certificates are read once at start. After a Secret was renewed, change `rolloutToken` to restart the pods one by one. The agent enrolment certificate is different: the agent renews it by itself after two thirds of its 30 day lifetime.
- The worker refuses a vault directory that group or others can write and a vault file that group or others can access in any way, and it does not follow symbolic links. A Secret volume cannot satisfy this for a non-root user, so the chart copies the Secret in an init container into a memory-backed volume with mode 0500 and files 0400. This needs a small helper image with a shell (`worker.vault.copyImage`). A changed vault Secret is picked up at the next pod start.

Names in certificates: the panel and the agents verify the control plane by the Service name `<name>-control` unless `agents.control.serverName` overrides it for the agents; front proxies verify the agents by the name they connect to. `serviceNames` gives the Services fixed short names (`agent`, `control`, `worker`, `web`) so that certificates issued by `setup generate` stay valid on a test cluster.

Loading the output of `setup generate` into a test cluster, with the exported directory in `$S` (keep it on a memory file system and delete it afterwards):

```
kubectl create secret generic waf-agent-gateway --from-file="$S/agent/gateway"
kubectl create secret generic waf-agent-origin --from-file="$S/agent/origin"
kubectl create secret generic waf-agent-control --from-file="$S/agent/control"
kubectl create secret generic waf-agent-session --from-file="$S/agent/session"
kubectl create secret generic waf-agent-policy --from-file="$S/agent/policy"
kubectl create secret generic waf-state --from-file="$S/agent/state"
kubectl create secret generic waf-control-tls --from-file="$S/control/tls.crt" --from-file="$S/control/tls.key"
kubectl create secret generic waf-control --from-file="$S/control"
kubectl create secret generic waf-migrate --from-file="$S/migrate"
kubectl create secret generic waf-worker-server --from-file="$S/worker/server"
kubectl create secret generic waf-web --from-file="$S/web"
kubectl create secret generic waf-postgres --from-file="$S/postgres"
kubectl create secret generic waf-valkey --from-file="$S/redis"
```

## Network separation

`networkPolicy.enabled` is on by default. The cluster needs a network plugin that enforces NetworkPolicy; without one the objects exist and nothing is filtered.

| Compose network | Rule in the chart |
|---|---|
| every `internal` network | one policy denies all ingress and egress for every pod of the release; each component then gets its own allow list |
| `origin` | agents may open connections to `agents.origin.egress.to` on the origin ports. With `agents.origin.isolate` the chart adds a policy on the origin pods that admits only the agents |
| `state` | only agents and the worker reach the state store |
| `ctl` | only agents reach the control plane on 8444 |
| `data` | only the control plane and the migration Job reach PostgreSQL |
| `panel` | the panel reaches only the control plane on 8443; the control plane accepts 8443 only from the panel and from `controlPlane.networkPolicy.apiFrom` |
| `mesh` | the proxy entry 8444 of the agents is closed until `agents.networkPolicy.proxyFrom` names the front proxies |
| `worker_edge` | the worker has no egress except DNS and the state store until `worker.networkPolicy.providerEgress` lists provider addresses; it accepts no connection from the panel, the control plane or the agents |
| `edge`, `agent_edge` | the data listener 8443 of the agents and the panel listener accept any source unless `dataFrom` or `web.networkPolicy.from` narrow it |

The control plane keeps one outbound rule to public addresses on ports 80 and 443. It is used only for the domain ownership check of a site and can be switched off with `controlPlane.networkPolicy.verificationEgress.enabled`.

The control plane trusts the forwarding header of the panel only from the ranges in `controlPlane.trustedProxies`. Set it to the pod network range that the panel pods use; while it is empty the control plane sees the panel pod as the client of every browser request, which affects every limit that is keyed by the client address.

Default values deliberately leave `agents.origin.egress.to` and the egress peers of external PostgreSQL and Valkey empty. Until the operator fills them the agents cannot reach an origin and no pod reaches a data store. Kubelet probes arrive from the node; most network plugins always admit them, which was not tested here.

## Agent identity and enrolment on Kubernetes

An agent in managed mode (`agents.policy.source: control`, the default) needs an identity. The identity and the last verified policy live in the state directory. There are two ways to obtain the identity; both are described in [agent-enrollment.md](agent-enrollment.md).

Unattended, for a pool of replicas: a join token.

1. An owner or admin creates a join token for the site (`POST /api/v1/orgs/{org}/sites/{site}/join-tokens`) with a lifetime and, if wanted, a maximum number of uses, and stores the value in a Secret:

   ```
   kubectl -n waf create secret generic waf-agent-join --from-file=token=/dev/stdin
   ```

2. `agents.join.existingSecret` names that Secret (`agents.join.key` names the key, default `token`). The chart mounts it at `/run/join/token` and sets `AGENT_JOIN_TOKEN_FILE`. The chart does not create the Secret and never sees its content. The volume is optional: a pod also starts when the Secret does not exist yet, logs that the file cannot be read and joins as soon as the Secret appears.
3. Every pod that starts without a valid identity (new replica, replaced pod, scaled-up pod) enrols itself, receives the policy and becomes ready. No command is run in the pod.
4. To rotate, create a new token, replace the Secret content and revoke the old token. The mounted file is updated in place by the kubelet and the agent reads the file again before every attempt. To stop new replicas from joining, revoke the token.

What an operator sees when the token is exhausted, expired or revoked: new pods stay not ready and log `join token in /run/join/token was refused by the control plane: it is unknown, expired, revoked or used up`; the rollout or scale-up does not progress, old pods keep serving; the token list of the site shows the token as `exhausted`, `expired` or `revoked` with a rising `refused_attempts`. Choose `max_uses` and the lifetime with the churn of the pool in mind: every replaced pod of a Deployment spends one use.

By hand, for single machines: a single-use enrolment code that is valid for 15 minutes.

Consequences for the chart:

- A new pod with an empty state volume starts, stays alive and is **not ready** until it holds an identity and has received a policy. It receives no traffic because the Service only lists ready pods.
- Without a join token, enrolment is one command per pod: put a fresh code into the Secret named by `agents.enrollment.existingSecret` (key `code`) and run `kubectl exec POD -c agent -- /app/agent enroll`. The running agent finds the identity at its next link round.
- With the default Deployment the state volume belongs to the pod. A replaced pod (rollout, node drain, scale-up) is a new agent. With a join token it joins by itself; the rollout waits for it, because `maxUnavailable` is zero, and old pods keep serving meanwhile.
- Every replaced pod leaves the record of its former identity behind. The record is listed as inactive once its certificate expired and is removed by the control plane after the retention period (`controlPlane.agentRetention`, passed as `CONTROL_AGENT_RETENTION`, default 7 days after the certificate expired, `off` to keep the records).
- With `agents.workload.kind: StatefulSet` and `agents.state.storage: pvc` every ordinal keeps its identity, its policy bundle and its sequence number across restarts and rollouts, and starts ready from the stored bundle even when the control plane is unreachable. The price is the update strategy of a StatefulSet: one pod is taken down before its replacement starts, so capacity drops by one pod during an update. Size the pool with that in mind.
- With `agents.policy.source: bundle` the agents start from a signed bundle in the policy Secret and need no enrolment. This is the mode of the compose demo agents. Only `setup generate` produces such a bundle today, for the demo site.

## Readiness of an agent

`GET /readyz` of an agent answers 200 when both conditions hold:

1. The agent holds a verified policy (from the state directory, from the control plane or from the bundle).
2. When a state store is configured (`AGENT_REDIS_ADDR`), active restrictions and session revocations were read from it at least once since the process started.

Until the second condition holds the agent does not open the data listener 8443 and the proxy entry 8444 either, so a front proxy that does not use the readiness probe gets a refused connection and not an answer from an agent without restrictions. The health listener, the management listener and the decision service start at once.

| Situation | Behaviour |
|---|---|
| State store reachable at start | The first load happens before the listeners start. Nothing is logged |
| State store unreachable at start | One log line (`state store is configured but unreachable, the agent stays not ready ...`). The agent retries every second. `waf_state_store_loaded 0` and `waf_state_store_wait_seconds` show the wait. The pod is alive and not ready |
| `AGENT_STATE_WAIT=0` (default, `agents.stateStore.wait`) | The agent waits without limit |
| `AGENT_STATE_WAIT=<duration>` between 1 second and 24 hours | After that time the agent logs that it becomes ready in degraded mode and opens its listeners with an empty restriction table. In degraded mode no rejection is counted and no restriction of any kind, for an address or for a session, is created (`STORE_UNAVAILABLE`), until the first load succeeded. `waf_state_store_degraded 1` |
| State store fails after the agent was ready | The agent stays ready and keeps applying the restrictions it holds. One log line for the outage and one for the recovery, `waf_state_store_up 0`, the heartbeat to the control plane reports health `degraded`, and `GET /internal/v1/state` on the management listener shows the detail |
| No state store configured | No wait. The in-memory store of a single agent is used |

A bounded wait trades protection for availability: with a positive `AGENT_STATE_WAIT` a starting agent can serve requests of a client that is restricted on the other agents until the store answers. The default does not make that trade.

Metrics of the gate on the management listener: `waf_state_store_configured`, `waf_state_store_loaded`, `waf_state_store_up`, `waf_state_store_degraded`, `waf_state_store_wait_seconds`, `waf_state_store_load_failures_total`.

## Behaviour when a component is lost

The statements below are taken from the code and the existing documents; the Kubernetes part is by design and unverified.

| Lost | Effect on traffic | Effect on other functions | Recovery |
|---|---|---|---|
| One agent pod | In-flight requests on that pod fail unless the pod was drained. The Service stops listing the pod when it is deleted or not ready. Other agents keep the same policy, restrictions and counters. | Uploads held in its quarantine are lost; their jobs expire. | The controller starts a replacement; see the enrolment section for managed mode. |
| Control plane | None. Agents keep deciding with the verified policy they hold. | No policy change, no enrolment, no join, no certificate renewal, no operator command, no panel. A new agent with an empty state volume cannot become ready; it retries the join with backoff up to five minutes. | Agents reconnect on their link interval. |
| Panel | None. | No user interface; the API of the control plane still works. | Stateless restart. |
| State store (Valkey) | Allow and block decisions continue on agents that were ready. Restrictions already in memory keep being applied; new rejections are blocked and cannot be counted (`STORE_UNAVAILABLE`). The decision service on 8445 answers 503 because it cannot guarantee replay protection. | No new restriction, no external action, no upload status across agents. The worker becomes not ready. Agents report health `degraded`. | Agents refresh every two seconds. An agent that **starts** while the store is unreachable stays not ready and keeps its data listeners closed until the first load succeeded, unless `AGENT_STATE_WAIT` allows a degraded start; see "Readiness of an agent". A rollout or scale-up therefore does not progress during a state store outage and the old pods keep serving. |
| State store data | As above, and all active restrictions, queues and ledgers are gone. Entries already written to provider firewalls are no longer tracked. | | Restore from backup; see [backup-and-restore.md](backup-and-restore.md). |
| PostgreSQL | None. | Control plane not ready, panel answers 503 for API calls. | Control plane pool reconnects. |
| Worker | None. Local restrictions are applied by the agents. | External firewall actions wait in the queue. Removals are never dropped. | Two workers may run; leases carry a fencing token. |
| Origin | The agent answers 502 or 504; the decision is unchanged and recorded separately. | | |

## Sizing the agent pool

The specification gives a first estimate once the sustainable rate of one replica has been measured for the real policy and traffic mix:

```
agents = ceil(peak requests per second / (measured sustainable requests per second of one replica × 0.70)) + 1
```

Example with invented numbers: a peak of 4,000 requests per second and a measured 1,000 per replica give `ceil(4000 / 700) + 1 = 7`.

This is only a starting estimate.

- The rate of one replica depends on the policy, the rule set, body sizes, uploads and the CPU limit. It must be measured on the target hardware. `make bench` measures a short local profile on one machine and is not a capacity statement.
- The front proxy, TLS, the network, the origin, the state store and the load generator have their own limits and must be measured separately.
- Growth is not assumed to be linear. Plot the real rate at two and at four replicas before trusting the formula.
- The `+ 1` covers one unavailable replica. With the StatefulSet workload a rolling update uses it.
- Each agent may run `imageParallel` image worker processes with `imageMemoryMb` each; the memory limit of the pod must cover them.

No measurement with more than the two compose agents exists in this repository.

## Rolling update and connection drain

Deployment strategy of the agents: `maxUnavailable: 0`, `maxSurge` from the values, `minReadySeconds: 5`. A new pod must pass `/readyz`, which requires a verified policy, before an old pod is removed.

What happens to an old pod, by design:

1. The pod is marked terminating and removed from the Service endpoints.
2. The pre-stop hook sleeps `agents.drain.preStopSeconds` (10 by default). The agent still accepts connections during this time, so proxies and load balancers that have not yet seen the endpoint change do not hit a closed port.
3. The agent receives SIGTERM, stops accepting connections and waits up to 20 seconds for open requests. This window is fixed in `cmd/agent`.
4. `terminationGracePeriodSeconds` (45 by default) must cover both; the chart refuses values below `preStopSeconds + 25`.

Limits that follow from the code: a request that runs longer than 20 seconds after SIGTERM is cut; long keep-alive connections are closed when idle; held uploads on the pod are lost.

The control plane, the worker and the panel also roll with `maxUnavailable: 0`.

Database migrations and their order:

| `migrations.mode` | Order | Use |
|---|---|---|
| `hook` (default) | The Job is a `pre-install,pre-upgrade` hook. Helm creates no Deployment of the release before the Job succeeded, on the first install and on every upgrade, so the control plane never starts before the schema exists. The ServiceAccount and the NetworkPolicy of the Job are hooks with a lower weight and exist before it | A database outside the release. The Secret `<name>-migrate` must exist before `helm install` |
| `job` | One plain Job per release revision, created together with everything else. The control plane may start before the Job finished; until then its API answers errors and agents retry | Only with the in-cluster demo database, which cannot exist before the release. The chart refuses `hook` together with `postgres.demo.enabled` |
| `none` | The operator runs `control migrate` | |

Hook objects are not part of the release: after `helm uninstall` the last migration Job, its ServiceAccount and its NetworkPolicy remain and can be deleted by hand. On a first install into a namespace that already denies egress by default, the NetworkPolicy hook opens the way to the database for the migration pods before the Job starts. The migration command stops when the database holds a newer migration than the binary.

## Autoscaling

The HorizontalPodAutoscaler is on by default and keeps at least two agents.

- CPU: target 60 percent of the CPU request. The remaining share is the headroom for a sudden increase while new pods start. Scale-up may double the pool every 30 seconds; scale-down removes one pod every two minutes after five quiet minutes.
- Reserved capacity: set `minReplicas` from the sizing formula for the expected peak, not for the average. The high-volume profile shows this with six replicas.
- Requests in flight: every agent exports the gauge `waf_inflight_requests` on the management listener: the number of requests that are inside the data listener or the proxy entry at this moment, from the first handler call until the response was written or the connection was aborted. It is the autoscaling signal of the product, because it rises with slow origins and with large bodies as well as with the request rate. Requests to the decision service on 8445 are not counted.
- `agents.autoscaling.inflightMetric` adds the gauge as a per-pod metric with an average target. A metrics adapter only has to expose the gauge under its own name; no rate rule is needed. The target is the number of concurrent requests one replica should carry on average: about 70 percent of the concurrency at which the measured latency of one replica starts to degrade. The value `50` in the values file and in the high-volume profile is a placeholder, not a measurement.
- Cost of the gauge: one atomic increment and one atomic decrement per request, no allocation. Measured on an Apple M5 with ten threads (`go test -bench Inflight ./cmd/agent`, five runs each): an empty handler takes 1.8 to 1.9 ns without and 4.0 to 4.5 ns with the gauge on one thread, about 2.5 ns added; with ten threads that do nothing else than call an empty handler the shared counter costs 53 to 79 ns per call, which is the worst case of contention and not a request; with a handler that hashes 4 KiB per call on ten threads the difference between the two variants was inside the run-to-run variation (178 to 308 ns without, 195 to 248 ns with). The machine was shared with other work during the runs. No measurement through the real gateway under load exists.
- Not available: a queue length. The agent does not queue requests; a request is in flight or refused.
- The autoscaler needs a metrics server for CPU and a custom metrics adapter for the gauge. Neither is part of the chart. The management listener requires a client certificate with the common name `control` or `tester`; the scraper needs one.
- In managed mode a new replica is ready only after it enrolled and received a policy. With `agents.join.existingSecret` that happens without an operator; without it, autoscaling of managed agents on a Deployment is not unattended.
- A new replica also waits for the state store, see "Readiness of an agent".

A PodDisruptionBudget allows one agent to be unavailable during voluntary disruptions. Pods are spread over zones and nodes with topology spread constraints and anti-affinity; the high-volume profile makes both mandatory.

## Profiles

| File | Purpose |
|---|---|
| `values.yaml` | Safe defaults: provider writes off, uploads on, automation off, no model provider configured, external data stores, placeholders ending in `.invalid` that must be replaced |
| `profiles/pilot.yaml` | Small pilot: two agents without autoscaling, data stores in another namespace, panel behind an Ingress |
| `profiles/high-volume.yaml` | Six to twenty-four agents behind a load balancer, mandatory zone spread, per-pod volume claims, two workers, two panel replicas |
| `profiles/local-demo.yaml` | Test cluster: in-cluster single replica PostgreSQL and Valkey, demo bundle, Service names that match `setup generate` |

The in-cluster PostgreSQL and Valkey are single replicas without backup or failover. They exist for demonstrations and tests only and are labelled `deployment-profile: demo-only`.

The binaries connect to PostgreSQL on port 5432 without TLS and to Valkey without TLS. External stores must therefore be reachable on a trusted network path. This is a property of the current code.

The high-volume profile adds an on-disk durable queue and a ClickHouse sink for masked events and minute summaries (`internal/control/olap`). When enabled via `CONTROL_CLICKHOUSE_URL`, accepted records flow asynchronously through a bounded, acknowledged queue to ClickHouse without blocking intake. The chart sets the ClickHouse endpoint and mounts the credential from a Kubernetes Secret when `clickhouse.enabled` is true. See `docs/high-volume.md` for queue guarantees, table schema, and reconciliation.

## Verifying the chart

On a host with the pinned Helm 3.22.2 binary:

```
helm lint --strict deploy/helm/wafvox
helm lint --strict deploy/helm/wafvox -f deploy/helm/wafvox/profiles/high-volume.yaml
helm template release deploy/helm/wafvox --namespace waf -f deploy/helm/wafvox/profiles/pilot.yaml
HELM=/path/to/helm PYTHONPATH=tools/qa python3 -m unittest discover -s tests/stage15/host -p 'test_chart.py'
```

The test renders the chart and asserts replicas, probes, update strategy, drain, disruption budget, autoscaler, security context, per-pod state volume, the absence of secret material, image pinning, the NetworkPolicy matrix and the values schema. It also compares ports, health paths and the secret layout with the source of the binaries so that the chart cannot drift silently.

## Not proven by experiment

- Installation of the chart on any cluster, including pod start, probes, Secret projection with `fsGroup`, the vault copy step and the two demo stores with a read-only root file system.
- Enforcement of the NetworkPolicies by a network plugin, and that kubelet probes pass them.
- Zero failed requests during a rolling update, during scale-down or when a node is drained. The drain design has not been exercised under load.
- Behaviour when an agent is killed under traffic: lost and repeated requests, interruption time, counter consistency.
- Loss and recovery of the state store, of the panel and of the control plane on Kubernetes.
- Autoscaling: reaction time, the in-flight gauge as a custom metric through a real adapter, a sensible target value.
- Unattended enrolment on a cluster: the join token Secret as a projected file with `fsGroup`, the in-place update of the file after the Secret was replaced, a scale-out of many replicas against the join rate limits, and the behaviour of a rollout while the token is exhausted. The agent logic and the control plane logic are covered by unit tests and database tests only.
- The migration hook order on a real install and upgrade, including a namespace that denies egress by default.
- An agent start during a state store outage on a cluster: the pod staying not ready, the closed data listeners as seen by a load balancer, and the degraded start after `AGENT_STATE_WAIT`.
- The cost of the in-flight gauge inside the real gateway under load, and its contention on machines with many cores.
- Cleanup of inactive agents at scale (thousands of expired identities per organisation).
- More than one control plane replica. The default is one.
- Capacity per replica and the growth from two to four replicas.
- Certificate renewal by restart under traffic.
