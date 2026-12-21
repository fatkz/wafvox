# Custom notification connector (`custom_webhook`)

Status: local contract passed

Sends a signed JSON event to the customer's own receiver when a restriction starts and when it ends. It is notification only: it does not block, does not read membership and never reports that a block took place. No verification was made with a live receiver: the client was tested only against the local receiver in the repository (`internal/waf/custom/customfake`).

## Product, version and licence

It is product-independent; any receiver that accepts POST over HTTPS can be used. There is no version, plan or licence requirement. The receiver address must be on the tenant's egress allowlist.

## Least privilege

No privilege is needed on the receiver; authentication is done only with the shared signing key. The key must be at least 16 bytes and must be kept in the agent vault.

## API version

Template format version `1`, event format version `1`, signature scheme `v1`. There is no official SDK to compare against.

## Template

The template is carried in the `waf.Config.Template` field; `Settings` must be empty.

| Field | Rule |
| --- | --- |
| `version` | `1` |
| `connector` | `custom_webhook` |
| `name` | 1-120 characters |
| `url` | `https://hostname[:port]/fixed/path`; no query, user info, fragment or variable |
| `mode` | `dry_run` or `live`; equal to the connection's mode |
| `signing.scheme` | `v1` |
| `signing.secret_ref` | `agent://secret/<name>` |
| `scope` | Equal to the connection's scope |
| `timeout_ms` | 1-10000 |
| `max_attempts` | 1-5; offered to the caller through `MaxAttempts()` |
| `include_ip` | If `true` the event carries the address; if `false` the address is never sent |
| `follow_redirects` | Must be `false` |

No free-form header or body field can be defined.

## Event

```json
{
  "version": 1,
  "type": "restriction.started",
  "event_id": "evt_5f0c…",
  "action_id": "act_demo_000001",
  "scope": {"environment": "test", "host": "s***.example.com", "method": "GET", "path": "/search"},
  "ends_at": "2026-12-17T18:10:00Z",
  "sent_at": "2026-12-17T18:00:00Z"
}
```

- `type`: `restriction.started` for an add, `restriction.ended` for a removal.
- The scope is masked: the first label of the hostname is hidden except for its first letter, and only the first segment of the path is sent (`/api/users/4711` → `/api/*`).
- The reason code, the operation ID, raw request data and secret values are not sent. The address appears in the `ip` field only if `include_ip: true`.

## Signature

Headers: `X-Wafvox-Timestamp` (Unix seconds), `X-Wafvox-Event-Id` (a unique ID regenerated on every delivery), `X-Wafvox-Signature`.

Signed text: `time + "." + event_id + "." + METHOD + "." + path + "." + hex(sha256(raw body))`. The signature has the form `v1=` + hex(HMAC-SHA256(key, text)).

For receivers, `custom.NewVerifier(key, clock).Verify(method, path, headers, body)` is provided:

- the comparison is constant-time;
- a timestamp more than 5 minutes old or ahead is rejected (`WEBHOOK_TIMESTAMP_STALE`);
- if the same event ID arrives a second time within the tolerance window it is rejected (`WEBHOOK_REPLAYED`); the ID is cached only after the signature has been verified;
- a missing or duplicated header becomes `WEBHOOK_SIGNATURE_MISSING`, a non-matching signature `WEBHOOK_SIGNATURE_INVALID`.

Because every delivery carries a new event ID, retrying a notification whose response was lost appears as a second event at the receiver; the receiver must deduplicate by `action_id` and `type`.

## Calls on the wire and result

- Add and removal: `POST <url>`; `Content-Type: application/json` and the three signature headers.
- A 2xx response is only `accepted` evidence: the result is always `pending` and the owner `unknown`. The job layer must not treat this as a verified block.
- `Status` makes no network call and always returns `pending` + `accepted` + `unknown`. `Test` does not send an event; reachability and credentials cannot be probed (`PROBE_NOT_AVAILABLE`).
- 3xx is not followed (`REDIRECT_REFUSED`); 401/403 `AUTH_REJECTED`, 429 `RATE_LIMITED`, 408/5xx `PROVIDER_UNAVAILABLE`, other 4xx `REQUEST_REJECTED`; a connection that drops after sending is `RESPONSE_LOST`.

## Quota and rate limit

There is no quota. A rate limit is understood only from the receiver's 429 and `Retry-After` response.

## Concurrency

The queue name has the form `custom_webhook:<receiver hostname>`. Events are independent of each other; there is no version token.

## Ownership

Ownership cannot be proven and is never reported. Member listing is not supported (`MEMBER_LISTING_NOT_SUPPORTED`).

## Not supported

Blocking, removal, reading membership, list publishing, scope enforcement (`ROUTE_SCOPE_NOT_SUPPORTED`), provider-side expiry, free-form headers and body, following redirects, an HTTP proxy.

## What could not be verified

- That the receiver really verifies the signature and acts on the event.
- No test was made with any live receiver.

## Sources consulted (18 December 2026)

- The Standard Webhooks specification (recommendations on the ID, timestamp tolerance and replay protection; this connector does not use that specification's header names or signature format): https://raw.githubusercontent.com/standard-webhooks/standard-webhooks/main/spec/standard-webhooks.md
- RFC 9110 (status codes, redirection): https://www.rfc-editor.org/rfc/rfc9110.txt
