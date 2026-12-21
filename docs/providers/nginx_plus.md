# NGINX Plus keyval (`nginx_plus`)

Status: local contract passed

This connector has not been tested against a live NGINX Plus installation. Every behaviour below was proven only against the local contract server `internal/waf/providers/nginxplus/nginxplusfake`.

An unlicensed product cannot be considered live-tested: the API and keyval modules exist only in the NGINX Plus subscription. A trial made with open source nginx or with an NGINX Plus without a valid licence does not substitute for a live test and does not change the status line in this document.

## Product, version and customer prerequisite

- Product: NGINX Plus `ngx_http_api_module` (REST API) and `ngx_http_keyval_module` (keyval zone).
- Licence: both are part of the "commercial subscription". Open source nginx has no API and no keyval; the connector reports this as the `LICENCE_REQUIRED` limit. R33 and later require a JWT licence file for every instance.
- Minimum version: the API and keyval arrived with R13 (nginx 1.13.3). The `type=ip` zone recommended by the connector requires R19 (nginx 1.17.1). A synchronized (`sync`) zone requires nginx 1.15.0. The current API version in the documentation is 10; the connector uses version 1 and above for the keyval endpoints and version 3 and above for the synchronization query.
- The connector does not create or modify rules. The customer prepares the following in advance:
  1. A keyval zone dedicated to this connection: `keyval_zone zone=<zone_name>:<size> type=ip state=<file>;` and `keyval $remote_addr $<variable> zone=<zone_name>;`.
  2. In the location named by `location_id`, a `map`/`if` rule that carries the hostname, method and path conditions and rejects the request while `$<variable>` is not empty.
  3. On every replica, an API location carrying `api write=on;` that verifies the client certificate (`ssl_verify_client on;`).
- The zone type must be `type=ip` (recommended) or `type=string`. In a `type=prefix` zone the key `192.0.2.2` also matches the address `192.0.2.25`; this type is not supported and, because it cannot be read from the API, the connector cannot probe for it (`ZONE_TYPE_NOT_VERIFIABLE`).
- A zone without `state=` that is not synchronized is emptied when nginx restarts. A zone with `sync` requires `timeout` and entries are deleted on their own when that time expires; if the time is shorter than the longest restriction the entry drops early.

## Settings

| Key | Format | Meaning |
| --- | --- | --- |
| `cluster_id` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | Name of the replica cluster. Queue lane `nginx_plus:<cluster_id>`. The replica addresses are not in this setting but in the worker's local configuration. |
| `api_version` | Integer between 1 and 99 | The API version in the URL, for example `9`. |
| `zone_name` | `[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}` | The dedicated keyval zone. |
| `location_id` | no spaces, at most 128 characters | Name of the location holding the blocking rule. Used only in reports; not sent on the wire. |
| `agent_identity_ref` | `agent://secret/<name>` | Client certificate and private key in the vault (`CERTIFICATE` and `PRIVATE KEY` blocks in a single PEM). |
| `scope_attested` (optional) | exactly `<METHOD> <hostname><path>`, for example `GET shop.example.com/search` | The operator's attestation that the rule in the `location_id` location is bound to this scope. If it is not identical to the connection scope the connection does not open. |

- The only accepted key besides the five required keys is `scope_attested`; any other key prevents the connection from opening.
- Replica addresses are comma-separated base addresses in `Deps.Endpoint` (for example `https://10.0.0.11:8443,https://10.0.0.12:8443`), at most 16 replicas. The address must be `https`; plain `http` is accepted only on a loopback address (`127.0.0.0/8`, `::1`, `localhost`) and in that case no certificate is presented. The address may carry a path prefix in front of `/api`.
- If `Deps.Endpoint` is empty the connection is created and `Preview` works with a placeholder address; every operation that needs the network returns `rejected` / `ENDPOINT_NOT_CONFIGURED`.
- `cfg.Mode` is not checked in the connector; the mode gate is in the job layer.

## Minimum permission

- API read (`api:read`), keyval read (`keyval:read`) and keyval write (`keyval:write`, that is `api write=on`).
- The client certificate must be able to reach only the API location. When the API location is `write=on` it opens all writable endpoints; the connector uses only the path of the single keyval zone.
- `Test` is read-only: `api:read` and `keyval:read` are proven. Write permission cannot be proven by a read-only probe; the first add shows it with `rejected` / `WRITE_DISABLED`.

## API

- Root: `<replica>/api/<api_version>`. Authorization is the TLS client certificate; there is no secret carried in a header. Requests with a body have `Content-Type: application/json`; every request has `Accept: application/json`.
- There is no official SDK; request shapes were compared only with the official module documentation.
- The per-request deadline is 10 s and the response read limit is 1 MiB. Redirects are not followed.

| Operation | Wire calls (for every replica) |
| --- | --- |
| Read | `GET /api/{ver}/http/keyvals/{zone}`: the whole zone arrives in a single response; there is no paging. |
| `Add` | All replicas are read → on every replica where the address is absent `POST /api/{ver}/http/keyvals/{zone}` with body `{"<address>":"<owner> <action>"}` (expected `201`) → the same replica is read again. |
| `Status` | All replicas are read. If the replicas disagree and all could be read, `GET /api/{ver}/stream/zone_sync/` on every replica. |
| `Remove` | All replicas are read → for every key whose value carries our marker `PATCH /api/{ver}/http/keyvals/{zone}` with body `{"<key>":null}` (expected `204`; `KeyvalKeyNotFound` counts as absence) → the replica is read again. |
| `Members` | All replicas are read. |
| `Test` | `GET /api/{ver}/nginx` and a zone read on every replica. |

- `DELETE /api/{ver}/http/keyvals/{zone}`, which deletes the whole zone, is not used on any path. The single function that sends requests accepts only `GET`, `POST` and `PATCH`; any other method is rejected with `unsupported` / `METHOD_NOT_ALLOWED` before reaching the network.
- A `PATCH` that changes a value is not sent either: if the address is already ours nothing is written.
- The key is the bare address (`192.0.2.25`, `2001:db8::25`) and carries no `/32` or `/128` suffix. This way the key matches `$remote_addr` in both a `type=ip` and a `type=string` zone. An IPv4-mapped IPv6 address is written as IPv4.

### Error mapping

| Observation | Result |
| --- | --- |
| Connection could not be established | `temporary` / `CONNECT_FAILED` |
| Write was sent, no response arrived and the re-read also failed | `unknown` / `RESPONSE_LOST` |
| Read was interrupted midway | `temporary` / `READ_INTERRUPTED` |
| TLS handshake was rejected or the server certificate could not be verified | `auth` / `TLS_REJECTED` |
| Non-JSON `400` on an `https` replica (the nginx client certificate error page) | `auth` / `CLIENT_CERT_REJECTED` |
| Non-JSON `404` (no API location) | `unsupported` / `LICENCE_REQUIRED` |
| `KeyvalNotFound` | `rejected` / `ZONE_NOT_FOUND` |
| `UnknownVersion` | `rejected` / `API_VERSION_NOT_SUPPORTED` |
| `MethodDisabled` | `rejected` / `WRITE_DISABLED` |
| `KeyvalKeyExists` | The replica is read again; success if the entry is ours, foreign otherwise |
| Response over 1 MiB | `rejected` / `RESPONSE_TOO_LARGE` |
| Unparseable body | `temporary` / `MALFORMED_RESPONSE` |
| Other status codes | `waf.FromHTTP` (429 and `Retry-After`, 401/403, 5xx, other 4xx) |

If the identity in the vault cannot be resolved `auth` / `IDENTITY_UNAVAILABLE` is returned; if the PEM cannot be read `auth` / `IDENTITY_INVALID` is returned and the network is not touched. Errors carry no response text.

## Quota and rate limit

- The API documentation defines no rate limit; if `429` arrives it is passed on as `rate_limited` with `Retry-After`.
- The quota is the zone's memory size and cannot be read from the API as an entry count limit; the `Test` report gives no quota.
- Because the whole zone is read on every operation, the connector does not work if the zone JSON exceeds 1 MiB (`RESPONSE_TOO_LARGE`). In a dedicated zone that means tens of thousands of addresses.
- The `POST`/`PATCH` body carries a single key and is far below the `client_body_buffer_size` limit.

## Concurrency model and replicas

- There is no version token. `POST` succeeds only if the key does not exist (`409 KeyvalKeyExists`), so an existing customer entry cannot be overwritten. The caller must queue the writes on the `nginx_plus:<cluster_id>` lane.
- Every replica is read separately and written separately. The result is `present` + `membership_checked` only if all replicas cover the address.
- If the replicas disagree the result is `pending` + `accepted` + `Operation: REPLICA_MISMATCH`. The single exception: if all replicas could be read and every replica lists this zone in its `GET /stream/zone_sync/` response (the zone is declared with `sync`), the result is `present` because the missing replica will be completed by synchronization.
- `REPLICA_MISMATCH` does not heal on its own (in a zone without synchronization). `Status` is read-only; the only operation that writes the missing replica is `Add`, and repeating it is safe.
- If our entry exists on no replica and at least one replica could not be read, the result is an error, not absence.
- `Remove` deletes on all replicas it can reach; if a replica cannot be read or deleted from, it returns that replica's error. In a synchronized zone too the removal is sent to every replica separately, because according to the documentation a deletion is applied only on the target node.
- After a write whose response was lost the replica is read again immediately; if the entry is visible the operation counts as a success. If the re-read fails as well `unknown` / `RESPONSE_LOST` is returned, and the retry reads first and recognizes the entry by its marker.

## Ownership evidence

- The value of the added key is `Deps.Owner + " " + ActionID` (example `wafvox:demo/test act_01KCA0010099`).
- A key is ours only if it denotes a single address and its value starts with `Deps.Owner + " "`. `RemoteRef` is the canonical prefix of the address (`192.0.2.25/32`).
- The same address (in whatever notation) whose value does not carry our marker, or any range covering the address, is foreign. While a foreign entry exists on any replica `Add` writes to no replica and returns `present` / `foreign`.
- `Remove` deletes only if `member.Claimed` is true, `member.RemoteRef` is empty or equals the canonical prefix, and the value still carries our marker. If our entry was deleted it returns `absent` + `removal_checked`; if we have no entry but a foreign entry covers the address it returns `present` / `foreign`.
- If the customer manually starts a keyval value with our marker that entry counts as ours; this is why the marker format carries the tenant and environment name.

## Not supported and limits

- There is no scope evidence: the `map`/`if` rule cannot be read from the API. Without `scope_attested`, `Test` returns `ScopeOK: false` and `SCOPE_NOT_VERIFIABLE`. With the attestation `ScopeOK: true` is returned and the capability limit stays visible as `SCOPE_OPERATOR_ATTESTED`.
- Provider-side expiry is not used (`PROVIDER_EXPIRY_NOT_USED`): the `expire` field returns `400` if `timeout` is not enabled on the zone, and this cannot be read from the API.
- Ranges are not added; only a single IPv4 and a single IPv6 address.
- `stream` keyval zones are not used.
- Keys that are not addresses are ignored; they must not be present in the dedicated zone.
- If the `Deps.HTTP` transport is not an `*http.Transport` the client certificate is added with `egress.WithClientCertificate`; if that fails as well `unsupported` / `CLIENT_CERT_NOT_SUPPORTED` is returned.

## What could not be verified

- No behaviour was tried on a real NGINX Plus; there was no licensed instance.
- That nginx returns a non-JSON `400` page when the client certificate is rejected was taken from nginx's known behaviour, not from the documentation. For that reason the connector treats every non-JSON `400` response on an `https` replica as a credential error.
- It was assumed that a server without an API location returns a non-JSON `404`; the `LICENCE_REQUIRED` mapping rests on this.
- The documentation does not state the shape of the `/stream/zone_sync/` response on an instance where synchronization is not configured. The connector treats only `200` and the zone name inside `zones` as synchronization evidence; every other response means no synchronization.
- The code names `KeyvalKeyNotFound`, `KeyvalKeyExists`, `MethodDisabled` are from the documentation; the exact field layout of the error body was compared only with the object definition in the documentation.
- The `nginx-plus-r<N>` format of the `build` field in the `GET /api/{ver}/nginx` response was taken from the documentation example (`nginx-plus-r27`). If the format does not match, `Test` reports the `LICENCE_REQUIRED` issue.
- The zone type and the `timeout` and `state` settings cannot be read from the API.
- The customer configuration above was compiled from documented directives; it was not parsed with a real nginx.

## Sources

Audit date: 2026-12-18.

- https://nginx.org/en/docs/http/ngx_http_api_module.html (endpoints, response objects, error codes, API version 10)
- https://nginx.org/en/docs/http/ngx_http_keyval_module.html (`keyval_zone`, `type`, `state`, `timeout`, `sync`)
- https://nginx.org/en/docs/stream/ngx_stream_zone_sync_module.html (synchronization module)
- https://docs.nginx.com/nginx/releases/ (R13, R19, R33 and current release notes)
- the `nginx_plus` profile in `connectors/providers.json`
