# Apache HTTP Server entry

This profile routes the protected virtual hosts and routes of an existing Apache HTTP Server 2.4 entry to the agent pool on the private network. The decision engine does not run inside the Apache process. After TLS termination the request is inspected by the agent, and the agent forwards allowed requests to the registered origin. Apache never connects to the origin directly.

```
Client → Apache (TLS, HTTP/1.1 and HTTP/2) → agent pool (mutual TLS, 8444) → private origin
```

Tested version: Apache HTTP Server 2.4.72, event MPM (official image, `deploy/versions.env`).

## Loaded modules

| Module | Purpose |
|---|---|
| `mod_proxy`, `mod_proxy_http` | Reverse proxy and HTTP/1.1 backend connection |
| `mod_proxy_balancer`, `mod_lbmethod_byrequests`, `mod_slotmem_shm` | Agent pool and distribution by request count |
| `mod_ssl`, `mod_socache_shmcb` | Client TLS and mutual TLS to the agent |
| `mod_http2` | HTTP/2 on the client side |
| `mod_remoteip` | Client address reported by a verified intermediate proxy |
| `mod_headers` | Rewriting of forwarding headers |
| `mod_reqtimeout` | Time limit for slow headers and bodies |
| `mod_rewrite` | Health endpoint and 421 for undefined domain names |

Forward proxying (`ProxyRequests On`), `mod_status`, `mod_info`, CGI and directory listing are not loaded.

## Installation steps

1. Start the agents on the private network. The agent's proxy listener (8444) accepts only the certificate names listed in `AGENT_TRUSTED_PROXIES`.
2. Prepare the server certificate for Apache (`front/`) and the client certificate that proves its identity to the agent. `SSLProxyMachineCertificateFile` expects the certificate and the private key in a single PEM file (`upstream/client.pem`, common name `apache`).
3. Write the agent addresses on the `BalancerMember` lines in `httpd.conf`, and the protected domain names on the `ServerName` and `ServerAlias` lines.
4. If a verified CDN or load balancer sits in front, write only that proxy's ownership-verified address range on the `RemoteIPTrustedProxy` line. Otherwise remove the `RemoteIPHeader` and `RemoteIPTrustedProxy` lines.
5. Check with `httpd -t`; if it passes, load with `httpd -k graceful`.

## Forwarding decisions

- `ProxyPass "/" "balancer://waf_agents/" nocanon` forwards the path without re-encoding it; the query string does not change.
- `ProxyPreserveHost On` carries the client's `Host` value to the agent. The agent rejects a domain name it does not know with 421.
- `ProxyAddHeaders Off` stops Apache from appending to the `X-Forwarded-For` value sent by the client. Headers are written as single values with `RequestHeader set`: `X-Forwarded-For` only from `REMOTE_ADDR`, `X-Forwarded-Proto` as `https`, `X-Forwarded-Host` as the validated server name. `Forwarded`, `X-Real-IP`, `X-Request-Id` and `X-Forwarded-Server` are removed.
- `mod_remoteip` uses the `X-Forwarded-For` value only on connections from the `RemoteIPTrustedProxy` range and picks the first untrusted address from the right of the chain. A value from any other source is ignored.
- The agent trusts these headers only on the proxy listener, whose peer is authenticated with mutual TLS.
- `ProxyVia Off` and `ServerTokens Prod` leak no version or internal name.
- The body limit has two layers. At the entry, httpd 2.4.72 applies `LimitRequestBody` to proxied requests as well: the global value is 1 MiB (`LimitRequestBody 1048576`), and `<Location "/images">` raises it to 17 MiB for the upload path. In addition two `RewriteCond` lines check the declared length before the request is proxied, 1 MiB everywhere except the upload path and 17 MiB on it, and return 413; the request does not go to the agent. In the agent, a body exceeding the route limit receives 413; on a rejected request the agent reads at most 1 MiB + 64 KiB (17 MiB + 64 KiB on a route whose body limit is above 64 KiB) and closes the connection. In every case no request goes to the origin.
- `mod_proxy_http` passes a body of known length to the agent with `Content-Length`, and a chunked body as chunked. The two forms are tested separately.
- With `maxattempts=1`, if a connection to one member cannot be established the request is tried once on the other member. A request that fails after the connection is established is not resent.
- If all pool members are in error the response is 503 with `Retry-After` and `Cache-Control: no-store`. There is no direct bypass path to the origin.
- `ProxyErrorOverride Off` leaves the status and the body of an agent answer as they are. This matters for the `502` with `response_withheld` that the agent sends when it withholds an origin response: the `ErrorDocument 502` text is used only for errors produced by Apache itself. The three `Header always set` lines are conditioned on the 502 and 503 status, not on which side produced the answer.
- `mod_cache` is not loaded on the protected virtual host. If a cache is added, hits bypass the agent.
- An undefined `Host` and an undefined server name fall to the first virtual host and receive 421.

## Upload paths

The global limit stays at 1 MiB. A route that accepts files needs the following for its path.

```
RewriteCond expr "%{REQUEST_URI} != '/images' && %{HTTP:Content-Length} -gt 1048576"
RewriteRule "^" "-" [R=413,L]
RewriteCond expr "%{REQUEST_URI} == '/images' && %{HTTP:Content-Length} -gt 17825792"
RewriteRule "^" "-" [R=413,L]

<Location "/images">
  LimitRequestBody 17825792
</Location>
```

- Another upload route needs the same three parts for its own path: the path is excluded from the 1 MiB condition, it gets its own 17 MiB condition, and it gets its own `<Location>` block with the same `LimitRequestBody`.
- 17825792 bytes is 17 MiB, above the 16 MiB ceiling of a multipart route in the policy. A body between the route limit and 17 MiB reaches the agent and is answered there with `BODY_TOO_LARGE`; a larger body is answered by Apache and never reaches the agent.
- The status path of held uploads, `/.well-known/waf/uploads/{job_id}`, goes through the same `ProxyPass` and needs no configuration.
- Policy fields, reason codes and the job API are in `docs/file-and-response-inspection.md`.

## Connection pool and MPM

`mod_proxy` keeps a separate connection pool for each pool member in each child process. The number of connections one process can open to one member is at most `ThreadsPerChild`.

| Setting | Value | Meaning |
|---|---|---|
| `ServerLimit` | 8 | Maximum child processes |
| `ThreadsPerChild` | 64 | Threads per process and upper bound of connections per member |
| `MaxRequestWorkers` | 512 | Upper bound of requests handled concurrently (8 × 64) |
| Maximum connections per member | 512 | 8 processes × 64 |
| `ttl=60` | 60 s | Lifetime of an idle backend connection |
| `connectiontimeout=1` | 1 s | Time to establish the agent connection |
| `retry=3` | 3 s | Retry interval for a failed member |

If the number of agents or `MaxRequestWorkers` changes, the file descriptor limit on the agent side must be kept above the maximum number of connections per member.

Each child process resolves a pool member name the first time it connects to that member. If the name cannot be resolved at that moment Apache answers 500 instead of the 503 it gives for a refused or timed out connection; the origin is not contacted in either case. Agent names must therefore stay resolvable while agents are down: use static host entries or service names that do not depend on a running agent. The Compose deployment pins both names with `extra_hosts` (`AGENT_POOL_ADDRESS`, `AGENT2_POOL_ADDRESS`).

## Differences from the NGINX profile

| Topic | NGINX | Apache |
|---|---|---|
| HTTP/1.1 connection after a 400 response | Stays open | Closed with `Connection: close` (core behaviour, for 400, 408, 411, 413, 414, 500, 501 and 503). The next request is handled normally on a new connection; HTTP/2 streams are not affected |
| Request body | Received in full first, then sent to the agent | Passed to the agent as it is read |
| Incomplete body | Connection closed after 10 s, or 408 | 408 after 10 s (`RequestReadTimeout body=10,MinRate=500`) |
| TLS with an undefined server name | Handshake is rejected | Handshake completes, response is 421 |
| Path containing an encoded slash (`%2F`) | Forwarded to the agent, the agent rejects it | Apache rejects it with 404 (`AllowEncodedSlashes Off`) |
| Reload | `nginx -s reload` | `httpd -k graceful` |

The decision, reason code, headers sent to the origin, body bytes, redirects and cookies are identical in the two profiles. This equivalence is tested by `TestFrontsReachTheSameOutcome` over twenty samples.

## Logging

The access log records the status, method, path without query (`%U`), bytes, duration and the `request_id` produced by the agent. The query string, cookies and the authorization header are not logged.

## Verification

| Command | Expected |
|---|---|
| `make integration-apache` | `httpd -t` passes, the shared integration matrix and the comparison of the two entries pass |
| `make qa-04` | The matrix with one agent and two agents; with the agents down, 503 and origin counter +0 |

## Zero-downtime reload

```
httpd -t && httpd -k graceful
```

Running processes finish their open requests; new processes start with the new configuration. If `httpd -t` fails nothing is loaded.

## Rollback

1. Restore the previous `httpd.conf` file.
2. Check with `httpd -t`.
3. Load with `httpd -k graceful`.
4. Verify with `make integration-apache`.

Taking the agent out of the path and pointing the `ProxyPass` target directly at the application is a deliberate security decision and requires an audit record. This repository contains no such bypass path.

## Limits

- HTTP content is not inspected in raw TCP traffic where HTTPS is not terminated.
- Content answered by Apache itself and requests rejected at the entry never reach the agent and are counted as "unseen traffic" in the coverage report.
- `ProxyRequests On` creates an open proxy and is not used in this profile.
