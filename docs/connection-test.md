# Connection test, readiness and coverage

A heartbeat only says that an agent can reach the control plane. It does not say that client traffic passes through the agent. The connection test proves the real path: client, public entry, agent, decision, origin.

## What the test does

1. An operator with `site.verify` starts the test from the panel (onboarding, step "Verify the connection") or with `POST /api/v1/orgs/{org}/sites/{site}/connection-tests`. The site must be verified, an agent of the site must be connected, and the probe request must be configured.
2. The control plane signs two single-use probe tokens with the policy signing key. Each token names the test, the site, the kind (`allow` or `refuse`), the SHA-256 digest of the body and an expiry of 60 seconds. Only the hash of each token is stored.
3. The command `connection.probe` is queued in the pulled command queue (decision K-051). One enrolled agent of the site takes it.
4. The agent sends two `POST` requests with a body to `https://<site hostname>[:<listener port>]<probe path>`: the configured body, which the active policy should allow, and a fixed refusal body. The token travels in the `X-Waf-Probe` header.
5. The agent that receives a request checks the token signature, the site, the expiry and that the nonce was not used before. It removes the header before the request goes further. The `allow` request passes through the normal decision path; the `refuse` request is answered `403` with reason `PROBE_REFUSED` by the built-in probe rule and never forwarded. The receiving agent reports the arrival (entry kind, body intact, decision applied, status, forward record) with `POST /agent/v1/connection/arrivals`. A token is accepted once; a second arrival is refused with `PROBE_USED`, and an arrival at an agent of another site or tenant with `PROBE_UNKNOWN`.
6. The sending agent returns what the client saw (status, problem code, cache and CDN headers) and, when a counter address is set, the origin test counter before and after each request.

The test passes only when, for both requests: the request arrived at an agent of this site with its token and unchanged body, the decision applied is the expected one (`allow` for the first, `block` with `PROBE_REFUSED` for the second), the client saw the same status as the agent, and the origin evidence agrees.

## Origin evidence

- **Origin test counter** (strong): an `https` address on the origin host that returns the request count, either a number or `{"total": n, "routes": {"POST /path": n}}`. The allowed request must change it by exactly one, the refused one by zero. The demo shop serves it at `https://shop:9443/__test/counter`.
- **Agent forward record** (weaker, used when no counter address is set): the agent records that it forwarded the allowed request to the origin and did not forward the refused one. The panel labels this kind as weaker.

## Limits on what is contacted

- The probe target is built by the agent from its own enrolment identity: the site hostname, the listener port stored on the site (443 or 1024 to 65535) and a path that must start with a single `/`. The command carries no host, so a site setting cannot turn the probe into a general request service.
- The counter address must use `https`, carry no credentials and name the origin host of the site. It is read with the agent's origin client certificate, `GET` only, at most 64 KiB, without following redirects.
- `AGENT_ENTRY_ADDRESS` lets the operator of the agent dial a fixed address instead of resolving the hostname: either one `host:port` for every entry, for example `nginx:8443` in the Compose stack where the public name does not resolve inside the container, or a list `hostname:port=host:port,...` that overrides only the listed entries (the test stack uses `shop.example.com:443=nginx:8443,shop.example.com:8443=labagent:8443`). TLS server name and `Host` remain the site hostname. Without it, or for an unlisted entry, the agent dials the public hostname only.
- The sample shop allows the agent certificate on its test hooks only when `SHOP_HOOK_CLIENTS` contains `agent`.

## Readiness for live enforcement

`sites.enforcement_ready` is written only by a finished connection test: `true` after a passed test, `false` after a failed one or when the listener port changes. A site is ready for live enforcement when the latest connection test passed and, if the site has firewall connections, the latest read-only test of each connection reports reachable, authorised, no missing permission and the scope check green. The `enforcement_ready` field of the site API, the connection readiness and the rollout gate all compute this with the same database function `waf.site_enforcement_ready`, so a connector test that turns red clears the badge at once and a green one restores it.

In a production environment, a rollout (`canary` or `full`) of a policy version that contains at least one route in `enforce` mode is refused with `409 SITE_NOT_READY` while the site is not ready. Test and staging environments are not gated.

`GET /api/v1/orgs/{org}/sites/{site}/connection` returns the entry, the test settings, the latest test (settled on read) and the readiness. `PUT` on the same path changes the listener port, the probe path, content type and body, the counter address and the declared reasons; it needs `project.write` and writes the audit record `site.connection_update`. Starting a test writes `site.connection_test`, its outcome `site.connection_result`.

## Coverage report

`GET /api/v1/orgs/{org}/sites/{site}/coverage` (panel: the coverage section of the connection step) lists three separate things for the last 24 hours:

- **Traffic sources**: requests per entry kind (`inline` for the direct listener, `nginx`, `apache`, `proxy` for other trusted proxies on the proxy listener, `adapter` for decision service calls) and per agent. Agents report cumulative counts every minute with `POST /agent/v1/connection/traffic`; the control plane stores hourly deltas for eight days.
- **Protected routes**: the routes of the active policy version, how many had traffic, how many had none, and how many carry `stream` content (`websocket`, `sse`) that is not inspected.
- **Reasons traffic may not reach the agent**: edge cache hits, static files served by the proxy, requests stopped at a CDN and refusals by the proxy. Each item says whether it was declared by the customer in the connection settings, measured by the latest connection test (cache or CDN headers on the probe exchange, a probe refused before it reached an agent), both or neither.
