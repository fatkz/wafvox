# Palo Alto PAN-OS EDL (`panos`)

Status: local contract passed

Audit date: 2026-12-18

This connector sends no request to the firewall. The agent publishes the restricted single addresses on itself as a versioned text list; PAN-OS pulls this list as an External Dynamic List (EDL) source of type IP List on its own schedule. No test was made with a real firewall: the client side was verified only against the local device simulator (`panosfake`).

## Product, version and licence

- Product: the PAN-OS firewall (and devices managed with Panorama), "Objects > External Dynamic Lists", type "IP List".
- Documents compared against: the current "Network Security: Security Policy" guide and the PAN-OS 11.1 administrator guide. The capacity table gives separate values for PAN-OS 12.2.4 and earlier and for 12.2.5 and later.
- Predefined IP lists require an active Threat Prevention licence. For an IP List pointing to your own source the page only says "check the licence and role requirements"; it names no specific subscription (see What cannot be verified).
- Live verification can be done only with a real firewall that has a supported version and a valid licence. A device without the required licence does not qualify: a device without a licence cannot count as live-tested.

## Minimum permission required

- There is no API permission on the provider side: the connector does not connect to the XML API, the REST API or Panorama.
- On the device side, "Client Authentication" is enabled on the EDL object and the list username and password are entered. PAN-OS offers this option only for an HTTPS source; the publishing address must be served over TLS and a Certificate Profile must be selected for the server certificate (`EDL_HTTPS_REQUIRED`).
- The list credentials serve only to read the list.

## Wire contract

| Operation | Outbound call | Local effect |
| --- | --- | --- |
| Add | none | The line is added to the new version of the list (`feed_published`). |
| Status | none | The published list and the devices' download record are read. |
| Remove | none | Only the line carrying our marker is removed from the new version. |
| The device's request | `GET /feeds/{list ID}.txt`, `Authorization: Basic …` | 200 (list), 304 (digest unchanged), 401, 404, 503 |

List format: one address per line, IPv4 as a plain address, IPv6 as a plain address, no comments, sorted numerically, a line break after the last line. The PAN-OS line syntax is `[IP, IP/mask or range] [space] [comment]`; the connector produces only the first form (a single address).

The list ID is derived from the `edl_name` value: `edl-<lowercased name>-<first 8 hexadecimal digits of the SHA-256 digest of the name>`. Two names that differ only in letter case map to separate lists. The full address to enter on the device appears in the `Preview` output.

## Quota and rate limit

- Publishing side: at most 50 000 addresses per list; when the limit is reached an add is rejected with `QUOTA_EXCEEDED`.
- Device side: the IP capacity is shared by all EDLs of the firewall and depends on the model and version (50 000 for PA-400, PA-500, PA-1400 and VM-Series; 150 000 or 300 000 on large models). Lines over the limit are skipped and a system log is written; lines count toward capacity only if the list is used in a rule. On the smallest model a single full list consumes the whole capacity (`EDL_CAPACITY_SHARED`). The connector cannot see the device's remaining capacity.
- The number of EDLs with unique sources is limited (current documentation 60, older versions 30).
- The check interval can only be five minutes, hourly, daily, weekly or monthly; the interval runs relative to the last commit. For that reason `refresh_seconds` can only be 300, 3600, 86400, 604800 or 2592000.
- The publisher does not limit the request rate; if the store cannot be read it returns 503 instead of an empty list.

## Concurrency

- Every add and removal is a single atomic script in the store; a change produces a new, increasing version, and if there is no change the version stays the same.
- Jobs writing to the same list are queued on the `panos:<edl_name>` lane.
- Even if two workers publish at the same moment no line is lost and the same version never appears with two different contents.

## Effect of an authentication failure

Official documentation: "If the server or client authentication fails, the firewall ceases to enforce policy based on the last successfully retrieved external dynamic list." In other words a 401 response from the publisher disables the whole list on the device. Therefore:

- when the vault cannot be read the publisher returns 503, not 401 (the device carries on with the old copy: "Unable to fetch external list. Using old copy for refresh.");
- when the list password is changed the device and the vault must be updated together (`EDL_AUTH_FAILURE_STOPS_ENFORCEMENT`).

## Evidence level

- `feed_published`: the line is in the published version; the device has not downloaded that version yet.
- `membership_checked`: every expected device has downloaded a version containing the line with its own credential and its last download is fresh. A download is not evidence of enforcement: that the list is used in a security rule, that the commit has completed and that traffic is blocked cannot be seen from here. The connector never reports `enforcement_checked`.
- `removal_checked`: every expected device has downloaded the version in which the line was removed, or a later one.
- A device whose last download is older than `3 × refresh_seconds` is stale; the state stays `pending` and `DEVICE_STALE` is added to the operation note.
- The operation value has the form `add:<version>` or `remove:<version>` (example: `remove:9 DEVICE_STALE`). The job layer hands this value back to the next status query: if the line is not in the list while `add:` is awaited, or the line is still ours while `remove:` is awaited, the status returns `pending` with no operation and no evidence, meaning the write must be made again. If the list has never been published the removal waits with the note `remove:0 FEED_NOT_PUBLISHED`.

## Not supported

- Route scope: the EDL is used as an address object in a security rule; hostname, method and path cannot be distinguished. `Test` always reports `ROUTE_SCOPE_NOT_SUPPORTED`, `ScopeOK` is false and route-based automation is off by default in this profile.
- Verification of the rule binding (`POLICY_BINDING_NOT_VERIFIED`): the connector does not read the device configuration.
- Subnet, range, domain name and URL lines; only single IPv4 and IPv6 addresses are published.
- Per-line expiry on the device side; triggering "Import Now"; creating the EDL object or the rule.

## Ownership

Every line has a marker in the publisher's store: `<owner> <action ID>`. A line is ours only if its marker starts with `<owner> `. Lines with another marker count as `foreign`; they are not added, not claimed and not deleted. The marker does not appear in the published text. A second action for the same address does not produce a new line.

## Settings

| Setting | Meaning | Rule |
| --- | --- | --- |
| `device_ref` | Expected device names and list passwords | `agent://secret/...`; content `name:password,name:password`; name `^[a-z0-9][a-z0-9._-]{0,62}$`, password `^[A-Za-z0-9._~+/=-]{16,128}$`; at most 32 pairs, names and passwords unique |
| `edl_name` | Name of the EDL object on the device | At most 32 characters; starts with a letter or digit; letters, digits, hyphen, underscore |
| `rule_ref` | Name of the security rule that uses the list | `agent://secret/...`; for the record only, not verified on the device |
| `refresh_seconds` | The "Check for updates" interval on the device | 300, 3600, 86400, 604800 or 2592000 |

The device name is the username of the Basic credential; every device must be given a separate name and password.

## What cannot be verified

- Whether PAN-OS sends `If-None-Match` is not documented. The publisher supports both paths; a full download (200) is also written to the download record.
- The behaviour on 404 and 503 responses is not stated separately; the documentation says the old copy is used in the case of "being unable to connect or unable to fetch for another reason". The simulator keeps the last copy on these responses.
- The allowed character set of the EDL name is not stated on the page checked (there is only the 32-character limit); the connector accepts a narrow set.
- The default check interval is stated differently on two pages (one page says five minutes, the other hourly); the connector accepts no default and the value is given explicitly.
- The subscription name required for an IP List pointing to your own source is not clear in the documentation.
- The equivalent of the monthly interval in seconds is not in the documentation; 2592000 (30 days) is used only to compute the staleness threshold.

## Official documents checked

- https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/external-dynamic-lists
- https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/external-dynamic-lists/formatting-guidelines-for-an-external-dynamic-list
- https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/external-dynamic-lists/configure-the-firewall-to-access-an-external-dynamic-list
- https://docs.paloaltonetworks.com/network-security/security-policy/administration/objects/external-dynamic-lists/retrieve-an-external-dynamic-list-from-the-web-server
- https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-an-external-dynamic-list-in-policy/external-dynamic-list
