# Custom list feed (`custom_feed`)

Status: local contract passed

Audit date: 2026-12-18

This connector sends no request to customer equipment. The agent publishes the restricted single addresses as a read-only, versioned and authenticated text list; the customer device (the consumer) pulls the list on its own schedule. The contract is defined in this document; there is no provider documentation or SDK to compare against. No test was made with a real consumer device: it was verified only against the local consumer simulator (`customfeedfake`).

## Product, version and licence

- Consumer: any customer equipment or script able to pull a plain-text IP list over HTTPS.
- Minimum requirement: HTTP/1.1, TLS, the ability to send an `Authorization` header. `ETag` support is optional.
- If the consumer is a licensed security product the external list feature may depend on the product's licence. A device without the required licence does not qualify: a device without a licence cannot count as live-tested.

## Minimum permission required

- The consumer is given only a credential for reading the list: a name and a secret value of at least 16 characters.
- The credential can be presented in two forms: `Authorization: Bearer <secret value>` or `Authorization: Basic <name:secret value>`. Both forms are compared in constant time.
- The connector has no privilege on the consumer.

## Wire contract

`GET /feeds/{feed_id}.txt`

| Response | Meaning | What the consumer must do |
| --- | --- | --- |
| 200 | Current list | If it received the body completely, put it in place of the old copy. |
| 304 | `If-None-Match` matched the current digest | Keep using the copy it has. |
| 401 | Credential missing or wrong (no detail is given) | Keep the old copy, fix the credential. |
| 404 | The list does not exist or does not belong to this environment (the two look the same) | Keep the old copy. |
| 405 | Method other than GET | - |
| 503 | Store or vault could not be read | Keep the old copy, retry later. |

Headers:

- `Content-Type: text/plain; charset=utf-8`
- `ETag`: SHA-256 digest of the body, hexadecimal and in quotes. The consumer can verify the body with this digest. 304 is returned only if `If-None-Match` matches this digest (in strong form or in weak form with the `W/` prefix); `If-None-Match: *` does not count as confirmation and the full body is returned.
- `X-Feed-Version`: increasing integer version.
- `Cache-Control: no-store`
- `Content-Length`: if the body arrives incomplete (the connection drops) the consumer must ignore the response.

Body: one address per line; IPv4 as a plain address (`192.0.2.25`), IPv6 as a plain address in RFC 5952 short form (`2001:db8::1`); there are no comments, empty lines, subnets or ranges; it is sorted numerically (IPv4 first); there is a line break after the last line. An empty list is valid: it is served only if the list was explicitly created or its last member was removed; an empty body is never returned in an error situation.

## Quota and rate limit

- At most 50 000 addresses per list; when the limit is reached an add is rejected with `QUOTA_EXCEEDED`.
- At most 32 consumer credentials per list.
- The publisher does not limit the request rate; the consumer should not pull more often than `refresh_seconds`.

## Concurrency

- Every add and removal is a single atomic script in the store; a change produces a new, increasing version, and if there is no change the version stays the same.
- Jobs writing to the same list are queued on the `custom_feed:<feed_id>` lane.
- Every successful 200 and 304 response is written to the download record with the consumer's name, the version and the time. On a 200 response the record is written after the body has been sent to the consumer and before the response completes; if the record cannot be written the response is cut off midway.

## Evidence level

- `feed_published`: the line is in the published version; the consumer has not downloaded that version yet.
- `membership_checked`: every expected consumer has downloaded a version containing the line with its own credential and its last download is fresh. A download is not evidence of enforcement: how and when the consumer applies the list cannot be seen (`CONSUMER_BEHAVIOUR_UNKNOWN`). The connector never reports `enforcement_checked`.
- `removal_checked`: every expected consumer has downloaded the version in which the line was removed, or a later one.
- A consumer whose last download is older than `3 × refresh_seconds` is stale; the state stays `pending` and `DEVICE_STALE` is added to the operation note.
- The operation value has the form `add:<version>` or `remove:<version>` (example: `remove:9 DEVICE_STALE`). The job layer hands this value back to the next status query: if the line is not in the list while `add:` is awaited, or the line is still ours while `remove:` is awaited, the status returns `pending` with no operation and no evidence, meaning the write must be made again. If the list has never been published the removal waits with the note `remove:0 FEED_NOT_PUBLISHED`.

## Not supported

- Route scope: the list is at IP level; it carries no hostname, method or path. `Test` always reports `ROUTE_SCOPE_NOT_SUPPORTED`, `ScopeOK` is false and route-based automation is off by default in this profile.
- Subnet and range lines, per-line expiry, notification to the consumer (push), write endpoints.
- Verification of the consumer's enforcement.

## Ownership

Every line has a marker in the publisher's store: `<owner> <action ID>`. A line is ours only if its marker starts with `<owner> `. Lines with another marker count as `foreign`; they are not added, not claimed and not deleted. The marker does not appear in the published text.

## Settings

| Setting | Meaning | Rule |
| --- | --- | --- |
| `feed_id` | List ID; the address becomes `/feeds/<feed_id>.txt` | `^[a-z][a-z0-9_-]{2,63}$` |
| `consumer_ref` | Expected consumer names and secret values | `agent://secret/...`; content `name:secret,name:secret`; name `^[a-z0-9][a-z0-9._-]{0,62}$`, secret value `^[A-Za-z0-9._~+/=-]{16,128}$`; at most 32 pairs, names and secret values unique |
| `refresh_seconds` | The consumer's pull interval | Between 10 and 2592000 |

## What cannot be verified

- The contract is ours; the part that cannot be verified is the consumer's behaviour: whether it uses `ETag`, whether it rejects an incomplete body, whether it keeps the old copy on error responses, and with what delay it applies the list must be tested separately for every product.
- If the consumer pulls from behind a proxy server it cannot be verified that the `Cache-Control: no-store` header is honoured; a stale copy does not appear in the download record and the state stays `pending`.

## Reference documents

- HTTP conditional requests, weak comparison for `ETag` and `If-None-Match` (RFC 9110, section 13.1.2): https://www.rfc-editor.org/rfc/rfc9110.txt
- IPv6 text representation, lowercase and shortest form (RFC 5952, section 4): https://www.rfc-editor.org/rfc/rfc5952.txt
