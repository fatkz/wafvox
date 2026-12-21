# Google Cloud Armor address group connector

Status: local contract passed

Provider ID `google_cloud_armor`, package `internal/waf/providers/gcarmor`, local protocol server `internal/waf/providers/gcarmor/gcarmorfake`. No call was made against a live Google Cloud account. Everything below rests on testing the client, written from the official documentation, against the local server.

## Product and minimum plan

- Product: Google Cloud Armor, a global backend security policy (`type: CLOUD_ARMOR`) and a Network Security API address group.
- Plan: the project must be enrolled in Cloud Armor Enterprise (`cloudArmorTier` value `CA_ENTERPRISE_PAYGO` or `CA_ENTERPRISE_ANNUAL`). On the standard tier address groups cannot be created or modified, and policies using the group are frozen. The connector reports this requirement as the `CLOUD_ARMOR_ENTERPRISE_REQUIRED` limit, reads the tier during the probe and produces the `ENTERPRISE_REQUIRED` scope issue on the standard tier.
- The Network Security API (`networksecurity.googleapis.com`) must be enabled in the project.
- The address group must carry `CLOUD_ARMOR` in its `purpose` field.

## What the customer must prepare

1. A project-scoped address group in the `global` location, dedicated to this connection. The group holds a single family (IPv4 or IPv6). Two families need two groups and two connections.
2. A rule in the policy at the configured priority, whose action is `deny(403)`, `deny(404)` or `deny(502)`, which is not in preview mode and whose expression is exactly the `&&` conjunction of these four conditions:

```
evaluateAddressGroup('GROUP_NAME', origin.ip) && request.headers['host'] == 'shop.example.com' && request.method == 'GET' && request.path == '/search'
```

The form `request.headers['host'].lower() == '...'` is accepted as well. The order of the conditions is free. An extra condition, `||`, negation, an exclusion list given as a third argument, or the use of `origin.user_ip` or `evaluateOrganizationAddressGroup` makes the scope unprovable and the probe reports it as a scope issue.

The connector does not create rules or groups and does not change the rule.

## Minimum permissions

| Permission | Where it is used |
|---|---|
| `networksecurity.addressGroups.get` | Reading the group, `listReferences` |
| `networksecurity.addressGroups.update` | `addItems`, `removeItems` |
| `networksecurity.operations.get` | Polling the long-running operation |
| `compute.securityPolicies.get` | Probing the rule binding |
| `compute.projects.get` | Reading the Cloud Armor tier |

The probe asks about write permission with the `testIamPermissions` call, without changing anything. The OAuth scope is `https://www.googleapis.com/auth/cloud-platform`; the real limit is the IAM permissions.

## Authentication

`identity_ref` points to a service account JSON key in the vault. The connector resolves the key only when a token is needed, produces the RS256-signed JWT assertion with the standard library (`iss` the service account email, `scope` the scope above, `aud` `https://oauth2.googleapis.com/token`, `iat` now, `exp` one hour later, `kid` in the header) and sends it to the token endpoint with `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`. The token endpoint is fixed. If `token_uri` in the key points to another address the credential is rejected. The access token is kept in memory and refreshed 60 seconds before it expires. If the API returns 401 the cached token is refreshed once and the request is repeated.

## API version and calls

Network Security API `v1`, Compute Engine API `v1`. No comparison was made with the official SDK; only the REST reference was followed.

| Operation | Call |
|---|---|
| Token | `POST https://oauth2.googleapis.com/token` |
| Read | `GET https://networksecurity.googleapis.com/v1/projects/{project}/locations/global/addressGroups/{group_name}` |
| Add | `POST .../addressGroups/{group_name}:addItems`, body `{"items":["192.0.2.25/32"],"requestId":"<uuid>"}` |
| Remove | `POST .../addressGroups/{group_name}:removeItems`, same body shape; the item is written in the form in which it is stored in the group |
| Operation polling | `GET https://networksecurity.googleapis.com/v1/projects/{project}/locations/global/operations/{id}` |
| Write permission probe | `POST .../addressGroups/{group_name}:testIamPermissions` |
| Users of the group | `GET .../addressGroups/{group_name}:listReferences`, until `nextPageToken` is exhausted |
| Rule | `GET https://compute.googleapis.com/compute/v1/projects/{project}/global/securityPolicies/{policy}?fields=...` |
| Tier | `GET https://compute.googleapis.com/compute/v1/projects/{project}?fields=cloudArmorTier` |

`requestId` is a version 5 UUID derived from the group name, the operation type, the action ID and a one-minute time window. A retry within the same minute carries the same ID and Google returns the same operation. The window is deliberately short: Google treats a request with the same ID as "completed" for at least 60 minutes, so a retry with the same ID of an operation that failed or was later rolled back would never be applied. Add and remove are idempotent anyway (the group is read before every write), so a window change does not lead to double application.

After the write is accepted the operation is polled at most five times, waiting about 3.75 seconds in total. If it becomes `done` the group is read again and membership evidence is returned. Otherwise the `pending` state and the operation name are returned, and the next status query polls this name. If the operation name was lost the status is read from group membership alone.

## Quota and rate limit

- Group capacity is set at creation and cannot be changed. A single group with the `CLOUD_ARMOR` purpose holds at most 150,000 IPv4 or 50,000 IPv6 ranges; at most 1,000 if the purpose is not `CLOUD_ARMOR` only.
- The connector compares the item count with the capacity before writing. If the group is full it returns `QUOTA_EXCEEDED` without sending anything. HTTP 413 and operation error code 8 are mapped to the same code.
- A 429 response is returned as `rate_limited` with the `Retry-After` delay.
- Response reading is limited to 1 MiB. If the group response exceeds it the operation is rejected with `RESPONSE_TOO_LARGE`. A dedicated group should be kept below roughly 40,000 items.

## Concurrency model

`addItems` and `removeItems` are single-item changes; the whole list is not written and customer items are not reordered. Writes to the same project are queued by the caller on the `google_cloud_armor:<project>` lane. If the provider returns 409 a `conflict` error is returned and the caller reruns the operation from the start.

## Ownership evidence

An address group has no per-item description field. Therefore:

- An item counts as ours only when the caller gives the `Claimed` flag and `RemoteRef` matches the canonical address (`192.0.2.25/32`).
- If on add the address is already in the group and is not claimed, the result is `foreign` and nothing is written. A wider customer range containing the address also counts as `foreign`.
- Removal takes out only the claimed single item. Wide ranges are not touched.
- Member listing is not supported (`MEMBER_LISTING_NOT_SUPPORTED`).

## Not supported

- Organization-scoped address groups and hierarchical security policies.
- Edge (`CLOUD_ARMOR_EDGE`) and regional security policies. Address groups can be used only in global backend policies.
- Two address families in the same group.
- Provider-side expiry. The agent deletes when the duration expires.
- Checking that the policy is attached to the backend service serving this hostname.
- Evidence of denial. The connector provides membership evidence at most.

## Settings

| Key | Format | Description |
|---|---|---|
| `project` | Project ID | An organization path is not accepted |
| `location` | `global` | No other location is accepted |
| `group_name` | Starts with a letter, up to 63 characters | The dedicated address group |
| `policy` | Compute resource name | The security policy |
| `priority` | Integer between 0 and 2147483646 | Priority of the deny rule |
| `identity_ref` | `agent://secret/...` | Service account JSON key |

## What could not be verified

- The documentation does not say which IAM permission the `listReferences` call requires. `networksecurity.addressGroups.get` was assumed. If the call returns 403 the probe reports `REFERENCES_NOT_VERIFIED` and does not confirm the scope.
- The exact form of the `securityPolicy` field in the `listReferences` response (a bare path or a full URL) and whether the `rulePriority` field is populated for Cloud Armor references are not in the documentation. The client accepts both forms and additionally scans the expressions of all rules in the policy.
- The HTTP code returned when capacity is exceeded is not documented for address groups. The Cloud Armor quota documentation says 413. The client checks the capacity itself before writing.
- Exactly which response a request repeated with the same `requestId` returns (the same operation or an error) is not clear in the documentation. The local server returns the same operation.
- Whether items are reformatted when stored (such as dropping the `/32` suffix) is not in the documentation. The client reads both forms and uses the stored form when removing.

## Official documents checked

Check date: 2026-12-18.

- https://docs.cloud.google.com/armor/docs/address-groups-using
- https://docs.cloud.google.com/armor/docs/address-groups-overview
- https://docs.cloud.google.com/armor/quotas
- https://docs.cloud.google.com/armor/docs/rules-language-reference
- https://docs.cloud.google.com/armor/docs/armor-enterprise-using
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/v1/projects.locations.addressGroups
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/v1/projects.locations.addressGroups/get
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/v1/projects.locations.addressGroups/addItems
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/v1/projects.locations.addressGroups/removeItems
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/v1/projects.locations.addressGroups/listReferences
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/v1/projects.locations.addressGroups/testIamPermissions
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/v1/ListAddressGroupReferencesResponse
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/v1/projects.locations.operations/get
- https://docs.cloud.google.com/firewall/docs/reference/network-security/rest/Shared.Types/ListOperationsResponse
- https://docs.cloud.google.com/compute/docs/reference/rest/v1/securityPolicies/get
- https://docs.cloud.google.com/compute/docs/reference/rest/v1/securityPolicies/getRule
- https://docs.cloud.google.com/compute/docs/reference/rest/v1/projects/get
- https://developers.google.com/identity/protocols/oauth2/service-account
