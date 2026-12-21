# FortiGate External Feed (`fortigate`)

Status: local contract passed

Audit date: 2026-12-18

This connector sends no request to FortiGate. The agent publishes the restricted single addresses on itself as a versioned text list; FortiGate pulls this list as an "IP address external feed" (formerly called a threat feed) on its own schedule. No test was made with a real device: the client side was verified only against the local device simulator (`fortigatefake`).

## Product, version and licence

- Product: FortiGate / FortiOS, the "Security Fabric > External Connectors > IP Address" feed (`config system external-resource`, `set type address`, `set update-method feed`).
- Documentation version compared against: FortiOS 7.6 (Administration Guide 7.6.6). No comparison was made with older or newer versions.
- The official pages state no separate licence requirement for the IP address feed (a FortiGuard licence is mentioned only for using the FortiGuard Category feed in the web filter); see What cannot be verified.
- Live verification can be done only with a real device that has a supported version and a valid licence. A device without the required licence does not qualify: a device without a licence cannot count as live-tested; a result obtained with a virtual device on an evaluation licence does not substitute for live evidence either.

## Minimum permission required

- There is no API permission on the provider side: the connector does not connect to the FortiGate management interface or REST API.
- The only things required on the device side are that it can reach the agent's publishing address over HTTPS, and the username and password defined for the feed (FortiOS setting: "HTTP basic authentication", CLI: `set username`, `set password`).
- The list credentials serve only to read the list; they carry no write or management privilege.

## Wire contract

| Operation | Outbound call | Local effect |
| --- | --- | --- |
| Add | none | The line is added to the new version of the list (`feed_published`). |
| Status | none | The published list and the devices' download record are read. |
| Remove | none | Only the line carrying our marker is removed from the new version. |
| The device's request | `GET /feeds/{feed_id}.txt`, `Authorization: Basic …` | 200 (list), 304 (digest unchanged), 401, 404, 503 |

List format: one address per line, IPv4 as a plain address (`192.0.2.25`), IPv6 as a plain address (`2001:db8::1`, no square brackets), no comments, sorted numerically, a line break after the last line. This format is a subset of the FortiOS "External resources file format" rules (FortiOS also accepts `#` comments, subnets and ranges; the connector never produces them).

Response headers: `Content-Type: text/plain; charset=utf-8`, `ETag` (SHA-256 digest of the body, in quotes), `X-Feed-Version`, `Cache-Control: no-store`. If `If-None-Match` matches the current digest 304 is returned.

## Quota and rate limit

- Publishing side: at most 50 000 addresses per list; when the limit is reached an add is rejected with `QUOTA_EXCEEDED`.
- Device side (FortiOS 7.6 table): the IP address line limit is shared by all feeds and depends on the model: entry-level 300 000, mid-range 1 000 000, high-end 5 000 000 lines; the file size limit is 32, 64 and 128 MB respectively. Lines over the limit are not loaded and the device shows a warning. The connector cannot see the device's remaining capacity (`DEVICE_ENTRY_LIMIT`).
- Refresh: the FortiOS `refresh-rate` is in minutes (1-43200, default 5); the refresh is triggered between 0 and this interval and is queued if other work is in progress. For that reason `refresh_seconds` must be a multiple of 60.
- The publisher does not limit the request rate; if the store cannot be read it returns 503 instead of an empty list.

## Concurrency

- Every add and removal is a single atomic script in the store; a change produces a new, increasing version, and if there is no change the version stays the same.
- Jobs writing to the same list are queued on the `fortigate:<feed_id>` lane.
- Even if two workers publish at the same moment no line is lost and the same version never appears with two different contents.

## Evidence level

- `feed_published`: the line is in the published version; the device has not downloaded that version yet.
- `membership_checked`: every expected device has downloaded a version containing the line with its own credential and its last download is fresh. A download is not evidence of enforcement: that the device uses the feed in a policy, that the policy is enabled and that it blocks traffic cannot be seen from here. The connector never reports `enforcement_checked`.
- `removal_checked`: every expected device has downloaded the version in which the line was removed, or a later one.
- A device whose last download is older than `3 × refresh_seconds` is stale; the state stays `pending` and `DEVICE_STALE` is added to the operation note.
- The operation value has the form `add:<version>` or `remove:<version>` (example: `remove:9 DEVICE_STALE`). The job layer hands this value back to the next status query: if the line is not in the list while `add:` is awaited, or the line is still ours while `remove:` is awaited, the status returns `pending` with no operation and no evidence, meaning the write must be made again. If the list has never been published the removal waits with the note `remove:0 FEED_NOT_PUBLISHED`.

## Not supported

- Route scope: the feed is bound to a policy at network level; hostname, method and path cannot be distinguished. `Test` always reports `ROUTE_SCOPE_NOT_SUPPORTED`, `ScopeOK` is false and route-based automation is off by default in this profile.
- Verification of the policy binding (`POLICY_BINDING_NOT_VERIFIED`): the connector does not read the device configuration.
- Subnet, range and domain name lines; only single IPv4 and IPv6 addresses are published.
- Per-line expiry on the device side; when the duration expires the line is removed by the local job.
- The push API (`update-method push`) is not used.

## Ownership

Every line has a marker in the publisher's store: `<owner> <action ID>`. A line is ours only if its marker starts with `<owner> `. Lines with another marker (added manually) count as `foreign`; they are not added, not claimed and not deleted. The marker does not appear in the published text. A second action for the same address does not produce a new line; the line is removed when the last reason goes away (ordering is in the job layer).

## Settings

| Setting | Meaning | Rule |
| --- | --- | --- |
| `device_ref` | Expected device names and list passwords | `agent://secret/...`; content `name:password,name:password`; name `^[a-z0-9][a-z0-9._-]{0,62}$`, password `^[A-Za-z0-9._~+/=-]{16,128}$`; at most 32 pairs, names and passwords unique |
| `feed_id` | List ID; the address becomes `/feeds/<feed_id>.txt` | `^[a-z][a-z0-9_-]{2,63}$` |
| `policy_ref` | ID of the policy that uses the feed | `agent://secret/...`; for the record only, not verified on the device |
| `refresh_seconds` | The device's `refresh-rate` value expressed in seconds | Between 60 and 2592000, a multiple of 60 |

The device name is the username of the Basic credential; every device must be given a separate name and password. On the device, `basic` or `full` must be selected for `server-identity-check` (default `none`).

## What cannot be verified

- Whether FortiOS sends `If-None-Match` is not documented. The publisher supports both paths; a full download (200) is also written to the download record.
- The documentation says only that the feed keeps working with the last copy when the connection is lost. It does not state the behaviour on 401, 404 and 503 responses; the simulator keeps the last copy.
- The licence requirement for the IP address feed is not stated explicitly on the pages checked.
- The delay before a downloaded list takes effect in a policy and the `User-Agent` value used by the device are not documented.
- How the line limit is shared in multi-VDOM installations is described in the documentation; the connector cannot take it into account.

## Official documents checked

- https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/891236/ip-address-external-feed
- https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/9463/external-feeds
- https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/379433/configuring-an-external-feed
