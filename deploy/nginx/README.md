# NGINX entry

This profile routes the protected virtual hosts and routes of an existing NGINX entry to the agent pool on the private network. After TLS termination the request is inspected by the agent, and the agent forwards allowed requests to the registered origin. NGINX never connects to the origin directly.

```
Client → NGINX (TLS, HTTP/1.1 and HTTP/2) → agent pool (mutual TLS, 8444) → private origin
```

Tested version: NGINX 1.30.9 (official image, `deploy/versions.env`). No commercial-edition feature is used.

## Files

| File | Content |
|---|---|
| `nginx.conf` | Process, log format, request limits, temporary file paths |
| `conf.d/waf.conf` | Agent pool, trusted proxy range, TLS listener, forwarding, error response |

## Installation steps

1. Start the agents on the private network. The agent's proxy listener (8444) accepts only the certificate names listed in `AGENT_TRUSTED_PROXIES`.
2. Prepare two certificates for NGINX: the server certificate presented to clients (`front/`) and the client certificate that proves its identity to the agent (`upstream/`, common name `nginx`).
3. Write the agent addresses into the `upstream waf_agents` block in `conf.d/waf.conf`. Write the protected domain names on the `server_name` line.
4. If a verified CDN or load balancer sits in front, write only that proxy's ownership-verified address range on the `set_real_ip_from` line. Otherwise remove these three lines.
5. Check with `nginx -t`; if it passes, load with `nginx -s reload`.

## Forwarding decisions

- `proxy_pass https://waf_agents;` carries no URI part, so the request path and query are forwarded unchanged.
- `proxy_http_version 1.1` and an empty `Connection` header keep pool connections alive. `keepalive 64` is the number of idle connections kept per worker process, not a limit on total concurrent connections.
- `Host` and `X-Forwarded-Host` are written from the validated `$host` value, `X-Forwarded-Proto` from `$scheme`, and `X-Forwarded-For` only from `$remote_addr`. The `X-Forwarded-For`, `Forwarded`, `X-Real-IP` and `X-Request-Id` headers sent by the client never reach the agent.
- The agent trusts these headers only on the proxy listener, whose peer is authenticated with mutual TLS. An invalid address claim marks the source address as "unverified" and no IP automation results from that request.
- The forwarding directives (`proxy_set_header`, `proxy_ssl_*`, buffering and timeouts) are set once at server level and inherited by every protected location. A location only carries `proxy_pass` and `error_page`.
- `proxy_request_buffering on` forwards bodies to the agent in one piece with `Content-Length`. The body limit has two layers: `client_max_body_size 1m` at the entry and the route limit in the agent. Both return 413 and no request goes to the origin.
- A body above 16 KiB (64 KiB on the upload path) is written under `/tmp/client_body`. In the Compose deployment this directory is on a `tmpfs` limited to 64 MiB, which holds three uploads of the largest allowed size at once; when it is full NGINX terminates the request with 500. Size the directory for the number of concurrent uploads a site expects.
- `proxy_next_upstream error timeout` moves to the next agent only when the connection cannot be established. POST, PATCH and similar calls whose request has been sent are not resent to a second agent.
- If the agent pool is unreachable the response is 503 with `Retry-After`. There is no direct bypass path to the origin.
- `error_page 502 504 =503` applies only to errors produced by NGINX itself. `proxy_intercept_errors` is not set, so an error answer of the agent is passed on unchanged. This matters for the `502` with `response_withheld` that the agent sends when it withholds an origin response: it reaches the client as sent.
- `proxy_cache` is not defined in the protected location. If a cache is added, hits bypass the agent, so it must only be used in unprotected static locations.
- An undefined `Host` receives 421, and a TLS handshake with an undefined server name is rejected.

## Upload paths

The global limit stays at 1 MiB. A route that accepts files gets its own exact-match location with a larger limit.

```
location = /images {
  client_max_body_size 17m;
  client_body_buffer_size 64k;
  client_body_timeout 30s;
  proxy_pass https://waf_agents;
  error_page 502 504 =503 @waf_unavailable;
}
```

- Add one such location for every upload route of the policy. A path without its own location keeps the 1 MiB limit, and a larger upload is rejected at the entry with 413.
- 17 MiB is above the 16 MiB ceiling of a multipart route in the policy. A body between the route limit and 17 MiB reaches the agent and is answered there with `BODY_TOO_LARGE`; a larger body is answered by NGINX and never reaches the agent.
- The status path of held uploads, `/.well-known/waf/uploads/{job_id}`, is served through `location /` and needs no configuration.
- Policy fields, reason codes and the job API are in `docs/file-and-response-inspection.md`.

## Logging

The access log records the status, method, path without query, timings, selected agent, the `request_id` produced by the agent and the NGINX `edge_id` value. The query string, cookies and the authorization header are not logged.

## Verification

| Command | Expected |
|---|---|
| `make integration-nginx` | `nginx -t` passes, the shared integration matrix passes with two agents |
| `make qa-03` | The matrix with one agent, two agents and the direct agent entry; with the agents down, 503 and origin counter +0 |

## Zero-downtime reload

```
nginx -t && nginx -s reload
```

New workers start with the new configuration; old workers finish open requests and exit. If `nginx -t` fails nothing is loaded and the running configuration does not change.

## Rollback

1. Restore the previous `nginx.conf` and `conf.d/waf.conf` files.
2. Check with `nginx -t`.
3. Load with `nginx -s reload`.
4. Verify with `make integration-nginx`.

If the agent has to be taken out of the path, pointing the protected `location` block back to the previous `proxy_pass` target is a deliberate security decision and requires an audit record. This repository contains no such bypass path.

## Limits

- HTTP content is not inspected in raw TCP traffic where HTTPS is not terminated.
- Static files answered by NGINX itself, cache hits and requests rejected at the entry never reach the agent and are counted as "unseen traffic" in the coverage report.
- NGINX resolves pool names once, at startup and on reload. Agent addresses must be stable. A name that cannot be resolved at that moment makes the start or reload fail, so the Compose deployment also pins both names with `extra_hosts` (`AGENT_POOL_ADDRESS`, `AGENT2_POOL_ADDRESS`). In the Compose deployment the agents use fixed addresses on the `mesh` network; in Kubernetes the Service address is given. If a name cannot be resolved NGINX does not start.
- `auth_request` treats a 2xx response as permission and does not carry the request body to the subrequest, so it is not used in this profile. `mirror` is for observation only; its result is not enforced.
