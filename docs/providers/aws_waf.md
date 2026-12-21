# AWS WAFv2 (`aws_waf`)

Status: local contract passed

This connector has not been tested against a live AWS account. Every behaviour below was proven only against the local contract server `internal/waf/providers/awswaf/awswaffake`. Signing was additionally tested with the `get-vanilla` and `post-vanilla` values of the SigV4 test suite published by AWS.

## Product, version and customer prerequisite

- Product: AWS WAFv2 (API version 2019-07-29, not "AWS WAF Classic"). No additional licence or plan is required; charging is per web ACL, per rule and per request.
- The connector does not create a web ACL, rule or IP set; it does not change the rule or the scope. The customer prepares the following in advance:
  1. An IP set dedicated to this connection, in a single address family (`IPV4` or `IPV6`). The other family needs a separate set and a separate connection.
  2. A rule in the web ACL whose action is `Block` and whose name is `rule_id`. The statement must be exactly an `AndStatement` combining four leaves:
     - `IPSetReferenceStatement` (the ARN of this set, without `IPSetForwardedIPConfig`),
     - `ByteMatchStatement`: `SingleHeader{Name: host}`, `EXACTLY`, the hostname (transformation `NONE` or `LOWERCASE`),
     - `ByteMatchStatement`: `Method`, `EXACTLY`, the method (transformation `NONE`),
     - `ByteMatchStatement`: `UriPath`, `EXACTLY`, the path (transformation `NONE`).

## Settings

| Key | Format | Meaning |
| --- | --- | --- |
| `scope` | `REGIONAL` or `CLOUDFRONT` | Resource scope. `CLOUDFRONT` is accepted only with `region = us-east-1`. |
| `region` | AWS region code (`eu-central-1`, `us-gov-west-1`, `cn-north-1`) | Endpoint `https://wafv2.<region>.amazonaws.com/` (`.amazonaws.com.cn` in `cn-` regions) and the signing region. |
| `ip_set_name` | `[A-Za-z0-9_-]{1,128}` | Name of the IP set. `GetIPSet` and `UpdateIPSet` require the name as well. |
| `ip_set_id` | UUID | ID of the IP set. |
| `web_acl_id` | `<name>/<uuid>` or a full web ACL ARN | The web ACL. **A bare UUID is rejected:** `GetWebACL` requires name + ID + scope (or the ARN) and the settings have no separate name key. If an ARN is given, the region inside it must equal `region` and its `regional`/`global` part must match `scope`; otherwise the connection does not open. Examples: `shop-acl/0a1b2c3d-2222-4aaa-8bbb-000000000002`, `arn:aws:wafv2:eu-central-1:123456789012:regional/webacl/shop-acl/0a1b2c3d-2222-4aaa-8bbb-000000000002`. |
| `rule_id` | `[A-Za-z0-9_-]{1,128}` | Name of the rule in the web ACL (`Rule.Name`). |
| `role_ref` | `agent://secret/<name>` | Credential in the vault. A plain value is not accepted. |

The key set is exact: a missing or extra key prevents the connection from opening. Queue lane: `aws_waf:<region>:<scope>:<ip_set_id>`. `cfg.Mode` is not checked in the connector; the mode gate is in the job layer.

`role_ref` resolves in the vault to the following JSON document; no other field is accepted:

```json
{"access_key_id": "AKIA...", "secret_access_key": "...", "session_token": "..."}
```

`session_token` is optional; if present it is sent in the `X-Amz-Security-Token` header and signed. Assuming a role (STS) is not the connector's job: the vault or the agent produces and renews the temporary credential. The credential is read from the vault again on every call.

## Minimum IAM permissions

- `wafv2:GetIPSet`
- `wafv2:UpdateIPSet`
- `wafv2:GetWebACL`

Only the ARNs of the relevant IP set and web ACL should be given as resources. `Test` is read-only: if `GetIPSet` and `GetWebACL` succeed these two permissions are proven; if `AccessDeniedException` is returned they go into the `Missing` list. `wafv2:UpdateIPSet` cannot be proven by a read-only probe (`WRITE_PERMISSION_NOT_VERIFIABLE`); the first add proves it.

## API

- Protocol: AWS JSON 1.1. Every call is `POST https://wafv2.<region>.amazonaws.com/`, `Content-Type: application/x-amz-json-1.1`, `X-Amz-Target: AWSWAF_20190729.<Operation>`.
- Signature: SigV4 written by hand with the standard library (service `wafv2`). The signed headers are `content-type;host;x-amz-date;x-amz-target` and, with a temporary credential, also `x-amz-security-token`. The SHA-256 digest of the body goes into the canonical request.
- The connector does not use an SDK. Member names and required fields were compared with the official API reference and the service model published by AWS (`aws/api-models-aws`, `wafv2-2019-07-29.json`; the model from which the AWS SDKs are generated); no specific SDK version was pinned.

| Operation | Wire calls (in order) |
| --- | --- |
| `Add` | `GetIPSet {Name, Scope, Id}` → if the address is absent `UpdateIPSet {Name, Scope, Id, Addresses, Description?, LockToken}` → `GetIPSet`. |
| `Status` | `GetIPSet`. |
| `Remove` | `GetIPSet` → `UpdateIPSet` (the full list with only the claimed CIDR removed, fresh `LockToken`) → `GetIPSet`. |
| `Members` | No network call; `unsupported` / `MEMBER_LISTING_NOT_SUPPORTED`. |
| `Test` | `GetIPSet` → `GetWebACL {Name, Scope, Id}`. |

`UpdateIPSet` replaces all mutable fields of the set. The connector therefore puts all customer addresses it read into `Addresses` with their original notation and order, appends its own `/32` or `/128` CIDR at the end, and writes back the `Description` value it read unchanged. An empty set is sent as `"Addresses": []`.

## Quota and rate limit

- An IP set holds at most 10,000 CIDRs; the `Test` report gives `Quota{Used: <address count>, Limit: 10000}`. On overrun AWS returns `WAFLimitsExceededException`: `rejected` / `QUOTA_EXCEEDED`.
- Fixed call quotas per account and region: 5 requests per second for every `Get`/`List` operation, 1 request per second for every `Create`/`Put`/`Update` operation. `ThrottlingException` (HTTP 400) and 429 responses become `rate_limited` / `RATE_LIMITED`; if `Retry-After` is present the delay is carried.
- An add or a remove costs two `GetIPSet` calls and one `UpdateIPSet`. The job layer should not schedule more than one write per second for the same lane.

## Concurrency model

- Optimistic lock: `GetIPSet` returns a `LockToken`, `UpdateIPSet` requires the same token. If the set changed in between AWS returns `WAFOptimisticLockException`: `conflict` / `VERSION_CONFLICT`. The connector does not retry internally; the caller reruns the operation from the start and the new read preserves the customer's intervening change.
- The caller must queue the writes on the `aws_waf:<region>:<scope>:<ip_set_id>` lane.
- Propagation of changes can take from seconds to minutes (`PROPAGATION_DELAY`). If the verification read after an accepted write does not show the change or fails, no error is returned; the result is `pending` + `accepted` + `RemoteRef` + `Operation` (the returned `NextLockToken`). The next `Status` gives the result by reading membership; `member.Pending` is not used.

## Ownership evidence

An IP set has no per-address description, tag or ID. Therefore:

- `RemoteRef` is the canonical CIDR form of the address (`192.0.2.25/32`, `2001:db8::25/128`).
- An address counts as ours only if `member.Claimed` is true and `member.RemoteRef` is empty or is the same canonical CIDR (`OWNERSHIP_BY_CLAIM_ONLY`).
- If during `Add` the address already exists and the member is not claimed, or a wider customer CIDR covering the address exists, the result is `present` / `foreign` and nothing is written.
- `Status` returns `present` / `unknown` for an unclaimed exact match and `present` / `foreign` for a covering range.
- `Remove` removes only the exact CIDR that is claimed and matches `RemoteRef`. If it is not claimed or `RemoteRef` does not match, it returns `present` / `foreign` and does not write. If there is no exact match (even if a covering customer range remains) it returns `absent` + `removal_checked`.

**Consequence for the job layer:** if `Add` returns `unknown` / `RESPONSE_LOST` the write may have been applied. If the retry is made with `Claimed = false` the address appears to have "already existed", counts as `foreign` and is never deleted. After a lost response the job layer must retry the member as claimed. If the write never arrived and the customer added the same `/32` address themselves at the same moment, this retry claims the customer's entry; in a product without a marker field this window cannot be closed.

## Not supported and limits

- There is no member listing (`MEMBER_LISTING_NOT_SUPPORTED`); reconciliation after a restart is done from the job record.
- There is no provider-side expiry (`PROVIDER_EXPIRY_NOT_SUPPORTED`).
- The set holds a single address family (`SINGLE_ADDRESS_FAMILY`): for an address of the wrong family `Add`, `Status` and `Remove` return `unsupported` / `ADDRESS_FAMILY_NOT_SUPPORTED`. `IPv4`/`IPv6` in the `Test` report reflect the family of the set.
- Ranges are not added; only `/32` and `/128`.
- AWS WAF has no "disabled rule". A rule whose action is not `Block` (`Count`, `Allow`, `Captcha`, `Challenge`) counts as `RULE_NOT_BLOCKING`.
- Whether other web ACLs and customer rule groups reference the same set cannot be seen with the minimum permission set (`IP_SET_REFERENCES_NOT_ENUMERABLE`). If the inspected web ACL contains a `RuleGroupReferenceStatement` the scope counts as unproven with `RULE_GROUP_NOT_INSPECTED`.
- Which resource the web ACL is attached to, and `Allow` rules that run before the rule, are not inspected.
- A templated path (`/users/{id}`) cannot be expressed with `EXACTLY`; `PATH_TEMPLATE_NOT_PROVABLE`.
- Only the region formats of the `aws`, `aws-cn` and `aws-us-gov` partitions are accepted. FIPS endpoints are not used.
- Scope issue codes: `IP_SET_NOT_READABLE`, `IP_SET_NOT_FOUND`, `IP_SET_SHARED`, `WEB_ACL_NOT_READABLE`, `WEB_ACL_NOT_FOUND`, `WEB_ACL_NOT_UNDERSTOOD`, `RULE_NOT_FOUND`, `RULE_NOT_BLOCKING`, `RULE_STATEMENT_NOT_EXACT`, `RULE_IP_SET_NOT_REFERENCED`, `RULE_HOST_MISMATCH`, `RULE_METHOD_MISMATCH`, `RULE_PATH_MISMATCH`, `RULE_GROUP_NOT_INSPECTED`, `PATH_TEMPLATE_NOT_PROVABLE`.

## Error mapping

The error type is read from the `x-amzn-ErrorType` header, otherwise from the `__type` field in the body; the type name or message never goes into the error code.

| Condition | Class / code |
| --- | --- |
| `WAFOptimisticLockException` | `conflict` / `VERSION_CONFLICT` |
| `WAFLimitsExceededException` | `rejected` / `QUOTA_EXCEEDED` |
| `ThrottlingException` and its variants, 429 | `rate_limited` / `RATE_LIMITED` |
| `WAFInternalErrorException`, `WAFUnavailableEntityException`, 408, 5xx | `temporary` / `PROVIDER_UNAVAILABLE` |
| `AccessDeniedException` | `auth` / `ACCESS_DENIED` |
| `UnrecognizedClientException`, `ExpiredTokenException`, `InvalidSignatureException`, `IncompleteSignature`, other 401/403 | `auth` / `AUTH_REJECTED` |
| Vault could not be read, credential document malformed | `auth` / `SECRET_UNAVAILABLE`, `SECRET_INVALID` |
| `WAFNonexistentItemException` | `rejected` / `NOT_FOUND` |
| Other 4xx | `rejected` / `REQUEST_REJECTED` |
| Connection could not be established | `temporary` / `CONNECT_FAILED` |
| Connection dropped during read, body truncated or malformed | `temporary` / `TRANSPORT_FAILED`, `RESPONSE_TRUNCATED`, `RESPONSE_INVALID` |
| Write was sent, response not received or unreadable | `unknown` / `RESPONSE_LOST` |
| Family mismatch | `unsupported` / `ADDRESS_FAMILY_NOT_SUPPORTED` |
| Member invalid or another scope | `rejected` / `MEMBER_INVALID`, `SCOPE_MISMATCH` |

Every call takes at most 10 s and the response is limited to 1 MiB (a set with 10,000 IPv6 CIDRs is about 0.5 MiB). The secret key, the session token and the provider response body never enter errors or logs; in the preview `Authorization` and `X-Amz-Security-Token` are masked.

## Local contract server

`awswaffake.New(now, WithPrefix(...), WithRegion(...), WithScope(...), WithFamily(...), WithSessionToken())` recomputes the SigV4 signature on every request with an independent implementation (credential scope, region, service, signed header set, ±5 min clock skew, session token), checks `X-Amz-Target` and the content type, decodes bodies with unknown fields disallowed, performs `LockToken` and family checks, and deletes `Description` if it is not sent. Controls: `Seed`, `SetDescription`, `FailNext`, `DropResponse`, `Truncate`, `ConcurrentChange`, `DelayVisibility`, `Revoke`, `Deny`, `SetQuota`, `SetScope`, `SetRules`. Readers: `Addresses`, `Description`, `LockToken`, `Updates`, `Calls`, `ARN`, `WebACLARN`.

## What could not be verified

- In the `GetWebACL` request all fields appear as "optional" in the documentation (because the ARN option was added); whether a call with only `Id` + `Scope` is accepted is not documented. The client always sends the `Name` + `Scope` + `Id` triple and rejects a bare UUID for that reason.
- The documentation does not state explicitly that compressed IPv6 notation (`2001:db8::25/128`) is accepted by `UpdateIPSet`; the examples use full notation. On read, every notation is converted to canonical form and compared.
- Whether the existing description is deleted when `Description` is not given in an `UpdateIPSet` request: the documentation says "all mutable fields are replaced"; the client stays on the safe side and writes back the description it read.
- Whether the address order and notation returned by AWS stay the same as what was sent; the client does not rely on it.
- Whether a `Retry-After` header comes with `ThrottlingException` responses; if not, a delay of 0 is reported and the job layer's own backoff applies.
- The HTTP status code for `AccessDeniedException` (the common errors page says 403; 400 is also seen in the JSON protocol); the client maps by type.
- Whether the `GetIPSet` response shows the old addresses during the propagation delay; the client handles both cases.
- The third example in the signing test (IAM `ListUsers`, signature `5d672d79…b5d7`) and the signing key derivation value (`c4afb1cc…a4b9`) were taken from AWS's old general reference pages; they could not be found in the online documentation today. The `get-vanilla` and `post-vanilla` signatures were verified today in the official test suite and the same code produces all three signatures.

## Sources

Checked on: 2026-12-18.

- https://docs.aws.amazon.com/waf/latest/APIReference/API_GetIPSet.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateIPSet.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_GetWebACL.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_IPSet.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_Rule.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_RuleAction.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_IPSetReferenceStatement.html
- https://docs.aws.amazon.com/waf/latest/APIReference/API_ByteMatchStatement.html
- https://docs.aws.amazon.com/waf/latest/APIReference/CommonErrors.html
- https://docs.aws.amazon.com/waf/latest/developerguide/limits.html
- https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
- https://raw.githubusercontent.com/aws/api-models-aws/main/models/wafv2/service/2019-07-29/wafv2-2019-07-29.json (service model: `AWSWAF_20190729`, `awsJson1_1`, endpoint prefix `wafv2`)
- https://raw.githubusercontent.com/awslabs/aws-c-auth/main/tests/aws-signing-test-suite/v4/get-vanilla/header-signature.txt and `.../post-vanilla/header-signature.txt` (SigV4 test suite)
