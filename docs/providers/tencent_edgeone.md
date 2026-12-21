# Tencent Cloud EdgeOne (`tencent_edgeone`)

Status: local contract passed

This connector has not been run against a live EdgeOne account. The behaviour below was tested only against the local contract server `internal/waf/providers/edgeone/edgeonefake`.

## Product and plan

- Product: Tencent Cloud EdgeOne, Web Protection custom rules and site-level IP groups.
- Plan: IP groups are available only on the Standard and Enterprise plans; on other plans this connector cannot be used.
- API: Tencent Cloud API 3.0, product `teo`, version `2022-09-01`, root `https://teo.tencentcloudapi.com` (the international documentation shows the name `teo.intl.tencentcloudapi.com`; both are the same API and the connector uses the first).
- SDK comparison: no comparison was made with the official SDK. The signature was written by hand from the pseudocode and the Java example in the official "Signature v3" document.

## Settings

| Setting | Format | Description |
| --- | --- | --- |
| `zone_id` | Lowercase letters and digits starting with `zone-` | Site ID |
| `ip_group_id` | Positive integer | ID of the IP group dedicated to this connection |
| `rule_id` | Letters, digits, `_`, `-` | ID of the PreciseMatchRule custom rule that uses the group |
| `credential_ref` | `agent://secret/...` | Vault entry holding the JSON value `{"secret_id": "...", "secret_key": "..."}` |

The key set is exactly this; a missing or extra key is rejected at setup. The secret is resolved from the vault on every call, not at setup.

## Minimum permissions (CAM)

- `teo:DescribeSecurityIPGroup`
- `teo:DescribeSecurityIPGroupContent`
- `teo:ModifySecurityIPGroup`
- `teo:DescribeIPGroupReferences`
- `teo:DescribeSecurityPolicy`

The probe (`Test`) makes only read calls. The `teo:ModifySecurityIPGroup` permission cannot be proven by a read-only probe; in the report it counts as neither granted nor missing.

## Calls on the wire

Every call is `POST /` with headers `Content-Type: application/json; charset=utf-8`, `X-TC-Action`, `X-TC-Version: 2022-09-01`, `X-TC-Timestamp`, `Authorization: TC3-HMAC-SHA256 Credential=<secret_id>/<date>/teo/tc3_request, SignedHeaders=content-type;host, Signature=<hex>`.

| Operation | Calls |
| --- | --- |
| Read | `DescribeSecurityIPGroup {ZoneId, GroupIds:[id]}`; if `IPTotalCount` exceeds the number of `Content` entries returned, all pages with `DescribeSecurityIPGroupContent {ZoneId, GroupId, Limit:2000, Offset}` |
| Add | Read, `ModifySecurityIPGroup {Mode:"append", IPGroup:{GroupId, Name, Content:[address], IPExpireInfo:[{ExpireTime, IPList:[address]}]}}`, read again |
| Remove | Read, `ModifySecurityIPGroup {Mode:"remove", IPGroup:{GroupId, Name, Content:[entry]}}`, read again |
| Test | `DescribeSecurityIPGroup`, `DescribeIPGroupReferences` (all pages), `DescribeSecurityPolicy` |

- `Mode: "update"` is never sent; that mode replaces the whole group.
- The name of the removal mode is `remove` in the current documentation (not `delete`).
- `IPExpireInfo.ExpireTime` is set only to the end time of the membership (rounded down to the second, UTC); a later time is never written.
- The address is written in bare form (`192.0.2.25`, `2001:db8::25`). IPv4 and IPv6 are supported.

## Paging and incomplete reads

`DescribeSecurityIPGroup` returns at most 2000 entries per group. If the total is larger the content is read page by page. A page that comes back empty, a read that ends before reaching the total, or a total that changes between pages does not count as "absent": the `PARTIAL_READ` (temporary) and `LIST_CHANGED_DURING_READ` (conflict) errors are returned respectively and nothing is written.

## Quota and rate limit

- Documented limit: 20 requests per second per API.
- The number of groups, the total number of entries and the number of entries with an expiry time depend on the plan quota; the quota cannot be read through the API, so the quota field in the report is empty.
- `LimitExceeded*` and `ResourceInsufficient` → `rejected / QUOTA_EXCEEDED`.
- `RequestLimitExceeded*` → `rate_limited` (the response carries no delay; 1 second is suggested). If HTTP 429 arrives the `Retry-After` header is used.
- `AuthFailure.SignatureExpire` → `auth / SIGNATURE_EXPIRED` (the clock skew has exceeded five minutes). Other `AuthFailure.*` → `auth / AUTH_REJECTED`. `UnauthorizedOperation*` → `auth / PERMISSION_DENIED`.
- `InternalError*`, `ServiceUnavailable`, `ResourceUnavailable`, HTTP 5xx → `temporary`.

## Concurrency

The `append` and `remove` modes write a delta; there is no concurrency token and none is needed. Changes the customer makes at the same moment are preserved. A `ResourceInUse*` response is returned as `conflict / RESOURCE_BUSY` and the operation is rerun. If the write response is lost on the way, `unknown / RESPONSE_LOST` is returned.

If the read after the write does not show the entry yet the result is `pending` + `accepted`; the operation value has the form `append:<RequestId>` or `remove:<RequestId>`. The provider has no pollable operation; the next `Status` call reads membership only.

## Ownership evidence

IP group entries carry no note or owner field. Therefore:

- An entry counts as ours only if the job layer gave the `Claimed` flag and the entry is exactly the same single address.
- A single entry read without `Claimed` has `unknown` ownership; an entry that already existed during `Add` and every wide range covering the address count as `foreign`, are not claimed and are not deleted.
- `Members` is not supported: `unsupported / MEMBER_LISTING_NOT_SUPPORTED`.

## Scope probe

`Test` does not return `scope_ok` without proving all of the following:

1. The group exists on the site.
2. `DescribeIPGroupReferences` returns only a single reference and that reference is the `rule_id` rule (`WebSec.PreciseMatchRule`), in the site policy or in the policy of exactly the same hostname.
3. The rule is enabled (`Enabled: on`), its action is `Deny` and `DenyActionParameters.BlockIp` is off.
4. The condition is exactly the `and` conjunction of these terms: `${http.request.ip} in ${security.ip_group['<group>'@'<zone>']}`, `${http.request.host} in ['<hostname>']` (not required in a hostname policy), `${http.request.method} in ['<method>']`, `${http.request.uri.path} in ['<path>']`. `or`, `not`, parentheses, multiple values or an extra term breaks the scope.

## Not supported

- Rules in a policy template (`WebSec.Template`) or of type BasicAccessRule: the path limit cannot be proven.
- Rules that match on `${http.request.xff_header_ip}`.
- Adding ranges (CIDR); only a single address is written.
- Listing the entries that belong to us from the provider.

## What could not be verified

- Exactly how an IP group is written inside a condition: the documentation gives the variable form (`${security.ip_group['123'@'zone-xyz']}`) but no complete example with the `in` operator. The connector accepts only the form above (with optional square brackets); any other form counts as a scope issue.
- How long a write takes to appear in reads and how long propagation to edge nodes takes.
- Whether the `append` and `remove` modes of the `ModifySecurityIPGroup` call ignore the `Name` field; the connector always sends the name it read unchanged.
- The exact error code returned on quota overrun (the `LimitExceeded` family was assumed).
- Whether the `ResourceInUse` code is really returned for IP group writes.

## Official documents consulted (2026-12-18)

- https://www.tencentcloud.com/document/product/1145/56151 (ModifySecurityIPGroup, last updated 2026-11-25)
- https://www.tencentcloud.com/document/product/1145/60598 (DescribeSecurityIPGroup)
- https://www.tencentcloud.com/document/product/1145/72283 (DescribeSecurityIPGroupContent)
- https://www.tencentcloud.com/document/product/1145/82562 (DescribeIPGroupReferences)
- https://www.tencentcloud.com/document/product/1145/50958 (DescribeSecurityPolicy)
- https://www.tencentcloud.com/document/api/1145/50547 (data types: IPGroup, IPExpireInfo, IPGroupReference, CustomRule, SecurityAction)
- https://www.tencentcloud.com/document/api/1145/50548 (error codes)
- https://www.tencentcloud.com/document/api/1145/50458 (Signature v3, last updated 2026-12-15)
- https://edgeone.ai/document/74786 (condition syntax)
- https://edgeone.ai/document/74787 (variables)
- https://edgeone.ai/document/57246 (IP groups, plan and quota)
