# Custom REST connector (`custom_rest`)

Status: local contract passed

Used to add, verify and remove a single-address restriction on a WAF or firewall product that has no ready-made profile, through the product's own REST API. The connector does not run code; it only interprets the closed, typed JSON template defined below. No verification was made with a live product: the client was tested only against the local protocol server in the repository (`internal/waf/custom/customfake`).

## Product, version and licence

- It is product-independent. The target API must offer these three operations: creating an entry (POST or PUT), reading status by entry ID (GET), removing by entry ID (DELETE or POST).
- The minimum version, plan or licence requirement belongs to the target product; the connector cannot read or report them.
- The target is called only over HTTPS and through a hostname (or `hostname:port`) on the tenant's egress allowlist. For targets on a private network (RFC 1918 etc.) the network must be explicitly allowed in the tenant policy.

## Least privilege

Use a separate identity on the target product that carries only these three privileges: creating a restriction, reading a restriction it created, deleting a restriction it created. In the capability output they appear under the names `restriction:create`, `restriction:read`, `restriction:delete`. Rule creation, list management or administrator privilege is not needed and must not be granted.

## API version

The template format is version `1` (`"version": 1`). The version of the target API is determined by the fixed paths in the template (example: `/api/v1/restrictions`). There is no official SDK to compare against.

## Template

The template is carried in the `waf.Config.Template` field; `Settings` must be empty. Example: `examples/custom-waf.json`.

| Field | Rule |
| --- | --- |
| `version` | `1` |
| `connector` | `custom_rest` |
| `name` | 1-120 characters, no control characters |
| `base_url` | `https://hostname[:port]`; no path, query, user info, fragment or variable; decimal/octal/hexadecimal address notation and a trailing dot are rejected |
| `mode` | `dry_run` or `live`; must equal the connection's mode (the mode check is in the job layer) |
| `auth` | One of the five schemes below |
| `scope` | `environment`, `host`, `method`, `path`; must equal the connection's scope |
| `timeout_ms` | 1-10000 |
| `max_attempts` | 1-5; the connector does not retry by itself, the value is offered to the caller through the `MaxAttempts()` method |
| `max_ttl_seconds` | 1-3600; a restriction whose remaining time exceeds this is rejected (`TTL_EXCEEDS_LIMIT`) |
| `follow_redirects` | Must be `false` |
| `operations.ban` | `method` POST/PUT, fixed `path`, `headers`, `body`, `accept`, `remote_id_pointer` |
| `operations.status` | `method` GET, `path` ending in `/{remote_id}`, `accept`, `state_pointer`, `active`, `removed`, optional `absent_on_404` |
| `operations.unban` | `method` DELETE/POST, `path` ending in `/{remote_id}`, `headers`, `accept`; a body only with POST |
| `operations.probe` | Optional; `method` GET, fixed `path`, `accept`. It is a read-only identity probe |

### Variables

Closed set: `action_id`, `operation_id`, `ip`, `host`, `method`, `path`, `remaining_seconds` (integer), `expires_at` (RFC 3339, UTC, second precision), `reason_code`, `remote_id`.

- A text is either a constant or exactly one `{variable}`. Concatenation (`ip-{ip}`), nested braces, expressions and unknown names are rejected during parsing.
- Variables are used only in JSON body values and in the values of allowed headers (in a header only `{operation_id}` and `{action_id}`). They cannot be used in the root address, in a header name or in credential fields. The only variable in a path is the trailing `/{remote_id}` segment; the ID must have the form `[A-Za-z0-9_-]{1,80}` and is encoded as a single path segment.
- Allowed headers: `Idempotency-Key`, `X-Idempotency-Key`, `X-Request-Id`, `X-Correlation-Id`.
- The body is typed: object, number, boolean, `null`, text. There are no arrays. A constant text is at most 256 bytes. At most 6 levels and 128 fields. Body fields whose name suggests a password, secret, token or credential, and constants starting with `agent://`, are rejected.
- The `ban` body must carry the variables `{ip}`, `{host}`, `{method}`, `{path}`, `{remaining_seconds}`, `{expires_at}` and `{action_id}` (the scope and the duration are always reported to the remote product).
- The `ban` request must contain an `Idempotency-Key` (or `X-Idempotency-Key`) header carrying `{operation_id}`.

### Credential schemes

Secret values cannot be written into the template; only an `agent://secret/<name>` reference is accepted and it is resolved only in the fields below. The values are read from the agent vault on every call (no restart is needed for rotation).

| `auth.type` | Fields | Request |
| --- | --- | --- |
| `bearer` | `secret_ref` | `Authorization: Bearer <value>` |
| `api_key_header` | `header` (`X-API-Key`, `X-Auth-Token`, `X-Api-Token`, `Api-Key`, `X-Access-Token`), `secret_ref` | The key in the selected header |
| `mtls` | `cert_ref`, `key_ref` (PEM) | Client certificate; no header. Requires an egress-protected client |
| `oauth2_client_credentials` | `token_url` (fixed, on the allowlist), `client_id`, `client_secret_ref`, optional `scope` | The token is obtained from `token_url` with HTTP Basic, cached until 30 seconds before it expires and sent only to the `base_url` root |
| `hmac` | `secret_ref` (at least 16 bytes), `signature_header` (`X-Signature`, `Signature`, `X-Hmac-Signature`), `timestamp_header` (`X-Timestamp`, `X-Signature-Timestamp`), optional `key_id` + `key_id_header` (`X-Key-Id`, `X-Api-Key-Id`) | Signature: `v1=` + hex(HMAC-SHA256(key, text)); text = method + `"\n"` + path + `"\n"` + time + `"\n"` + hex(sha256(body)); the time is in Unix seconds |

## Calls on the wire

- Add: if we hold an entry ID, `status` is read first; if the entry is active nothing is written. Otherwise `ban` is sent. On a 200/201 response the ID under `remote_id_pointer` is read and verified with `status`; a 202 response is acceptance only.
- Status: `status` is read. If the value under `state_pointer` is in the `active` list it is membership evidence, if it is in the `removed` list it is removal evidence; every other value is pending.
- Removal: first `status`, then `unban` if the entry is still there, then `status` again.
- Preview (`Preview`) touches neither the network nor the vault; credential headers are shown as `[REDACTED]`. For the sample inputs the output matches the `custom` array in `examples/http-preview.json`, mask included.

## Response rules

- Success is only the 2xx codes in the `accept` list. A missing body, a non-JSON body, a duplicated field, a field the pointer does not reach, or a non-text ID or state does not count as success (`RESPONSE_BODY_MISSING`, `RESPONSE_NOT_JSON`, `REMOTE_ID_MISSING`, `REMOTE_ID_INVALID`, `STATE_MISSING`, `STATE_INVALID`, `RESPONSE_TOO_LARGE`).
- 202 is never completion: the result is `pending` + `accepted`, and membership is proven only once `status` shows the active state.
- An unexpected 404 is never success (`UNEXPECTED_NOT_FOUND`). A 404 on `status` is removal evidence only if these two conditions hold together: the template has `absent_on_404: true`, and within the same operation an earlier authenticated call received a success code (a previous `status`, `unban` or `probe`). If there is no evidence and `probe` is defined, it is called first and then `status` is repeated; if it still cannot be proven the result is the `NOT_FOUND_UNPROVEN` error.
- 3xx responses are not followed (`REDIRECT_REFUSED`). 401/403 become `AUTH_REJECTED`, 409/412 `VERSION_CONFLICT`, 408/5xx `PROVIDER_UNAVAILABLE`, 429 `RATE_LIMITED` (with `Retry-After`), other 4xx `REQUEST_REJECTED`.
- If the connection drops after a write request was sent the result is `RESPONSE_LOST` (unknown). Retrying with the same `operation_id` is safe; the connector does not repeat write requests on its own.
- At most 1 MiB of the response body is read; the raw body is never written to an error message, a log or a result.

## Quota and rate limit

Quota information is not read. A rate limit is understood only through 429 and `Retry-After`. The caller must not exceed the `MaxAttempts()` value.

## Concurrency

The queue name has the form `custom_rest:<base_url hostname>`; writes to the same target are queued by the caller. Entries are created and deleted one by one; there is no list replacement and no version token.

## Ownership

An entry that is ours is one carrying the ID (`RemoteRef`) returned in the response to our own `ban` call. The status of an ID we do not hold can be read but is never claimed (`unknown`); on a removal request `foreign` is reported and it is not deleted. Member listing is not supported (`MEMBER_LISTING_NOT_SUPPORTED`).

## Not supported

- Listing members, searching by address, address ranges.
- Evidence that the scope is really applied on the remote product (`SCOPE_NOT_VERIFIABLE`) and measurement of the blocking (`ENFORCEMENT_NOT_VERIFIABLE`). `Test` always returns `scope_ok: false`.
- Relying on provider-side expiry: the end time is reported but removal is always done separately.
- A numeric entry ID, a request body containing an array, query parameters, free-form headers, following redirects, an HTTP proxy.

## Lifecycle helpers

`custom.Parse` / `custom.Import` apply the same strict validation; errors point to the field with a JSON Pointer and do not contain the value. `Export` produces canonical JSON with a fixed field order. `custom.Diff` gives the added, removed and changed fields between two versions with JSON Pointers; because templates cannot carry secret values, the diff contains no secret value either.

## What could not be verified

- That the target product really implements the `Idempotency-Key` header. The header is an IETF draft (not a standard); if the product does not implement it, a second entry may be created when a `ban` whose response was lost is retried.
- That the target product applies the scope and the end time, returns 404 only when the entry does not exist, and that the token/key scope is limited to least privilege.
- No test was made with any live product.

## Sources consulted (18 December 2026)

- RFC 6749, sections 2.3.1, 4.4 and 5.1 (client credentials flow, Basic credentials, token response): https://www.rfc-editor.org/rfc/rfc6749.txt
- RFC 6901 (JSON Pointer): https://www.rfc-editor.org/rfc/rfc6901.txt
- RFC 9110 (status codes, redirection): https://www.rfc-editor.org/rfc/rfc9110.txt
- IETF draft, Idempotency-Key header (version 09): https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/
