# Azure Front Door WAF connector

Status: local contract passed

Provider ID `azure_front_door`, package `internal/waf/providers/azurefd`, local protocol server `internal/waf/providers/azurefd/azurefdfake`. No call was made against a live Azure subscription. Everything below rests on testing the client, written from the official documentation, against the local server.

## Product and minimum plan

- Product: the Web Application Firewall policy on Azure Front Door (`Microsoft.Network/FrontDoorWebApplicationFirewallPolicies`).
- Plan: the policy tier can be `Classic_AzureFrontDoor`, `Standard_AzureFrontDoor` or `Premium_AzureFrontDoor`. The custom rule documentation is written for Standard and Premium; the REST examples show custom rules on the classic tier as well. The connector reads the tier from the `sku.name` field and shows it as the plan in the report. Policies attached to classic Front Door are verified only through `frontendEndpointLinks`.
- The policy must be in prevention mode (`mode: Prevention`) and enabled. In detection mode matching requests are only logged; the probe reports this as `POLICY_DETECTION_ONLY`.

## What the customer must prepare

A custom rule in the policy with the configured name, of type `MatchRule`, with action `Block`, in the enabled state, and carrying exactly these four conditions:

| Condition | Variable | Operator | Value |
|---|---|---|---|
| Address | `SocketAddr` or `RemoteAddr` | `IPMatch`, no negation | A permanent placeholder value, for example `192.0.2.1/32` |
| Hostname | `RequestHeader`, selector `Host` | `Equal` | `shop.example.com` (only the `Lowercase` transform is accepted) |
| Method | `RequestMethod` | `Equal` | `GET` |
| Path | `RequestUri` | `Equal` or `RegEx` | `/search` or `^/search(\?.*)?$` |

The connector does not create rules. It only adds a value to the `matchValue` list of the IPMatch condition or removes its own value from the list.

`RemoteAddr` takes the client address from the `X-Forwarded-For` header. `SocketAddr` is the source address seen by the WAF; if the client is behind a proxy it is the proxy's address. The probe reports which one is used with the code `MATCH_VARIABLE_REMOTE_ADDR` or `MATCH_VARIABLE_SOCKET_ADDR`.

## Minimum permissions

| Permission | Where it is used |
|---|---|
| `Microsoft.Network/frontDoorWebApplicationFirewallPolicies/read` | Reading the policy |
| `Microsoft.Network/frontDoorWebApplicationFirewallPolicies/write` | Writing the policy back |
| `Microsoft.Cdn/profiles/securityPolicies/read` | Probing attached security policies |
| `Microsoft.Cdn/profiles/customDomains/read` | Resolving attached custom domains |
| `Microsoft.Cdn/profiles/afdEndpoints/read` | Resolving attached endpoints |
| `Microsoft.Network/frontDoors/frontendEndpoints/read` | Resolving classic endpoints |

Write permission cannot be proven by a read-only probe; it is tested on the first write (`WRITE_PERMISSION_NOT_VERIFIED`).

## Authentication

`identity_ref` points to a JSON value of the form `{"client_id":"...","client_secret":"..."}` in the vault. The connector resolves it only when a token is needed and goes to the tenant's token endpoint with the client credentials flow:

`POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`, form fields `grant_type=client_credentials`, `client_id`, `client_secret`, `scope=https://management.azure.com/.default`.

The access token is kept in memory and refreshed 60 seconds before it expires. If the API returns 401 the token is refreshed once and the request is repeated.

## API version and calls

- WAF policy: `api-version=2026-04-01`. This is the newest stable version listed on the documentation page.
- Front Door Standard and Premium security policy, custom domain and endpoint: `api-version=2026-10-01`.
- Classic Front Door frontend endpoint: `api-version=2019-05-01`.

No detailed comparison with the official SDK was made. The examples in the REST documentation refer to `armfrontdoor` v1.3.0 and `armcdn` v4.0.0; the field names are consistent with those examples.

| Operation | Call |
|---|---|
| Read | `GET https://management.azure.com/subscriptions/{subscription}/resourceGroups/{rg}/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/{policy_name}?api-version=2026-04-01` |
| Write | `PUT` to the same address, header `If-Match: <etag>`, body is the whole policy as read |
| Links | `GET https://management.azure.com{id}?api-version=...` for the policy's `securityPolicyLinks` and `frontendEndpointLinks` IDs |

The body written is the document that was read: `location`, `tags`, `sku`, `etag` and everything under `properties` (managed rules, policy settings, other custom rules) is sent back as is. Only the read-only fields (`id`, `name`, `type`, `provisioningState`, `resourceState` and the three link lists) are removed. Numbers are preserved as text. The value is appended to the end of the list; on removal only that item is taken out and the order of the customer values does not change.

After the write is accepted, `provisioningState` is polled at most four times, waiting about 7.5 seconds in total. If it becomes `Succeeded` the policy is read again and membership evidence is returned. Otherwise the `pending` state and the `provisioning` operation marker are returned. `Failed` or `Canceled` is returned as a temporary error (`PROVISIONING_FAILED`). Because the status query reads the policy itself, it reaches the correct result even if the operation marker is lost.

## Quota and rate limit

- A match condition holds at most 600 address ranges. The connector counts before writing and, if the list is full, returns `QUOTA_EXCEEDED` without sending anything. The report gives the used and maximum number of values.
- There are at most 100 custom rules per policy and at most 10 conditions per rule. The connector does not add rules or conditions.
- A 429 response is returned as `rate_limited` with the `Retry-After` delay.
- Response reading is limited to 1 MiB. A larger policy is rejected with `RESPONSE_TOO_LARGE`.
- Policy changes propagate to edge locations within minutes. Membership evidence does not show that propagation has finished.

## Concurrency model

The policy is a single resource and is written as a whole. On every write the connector sends the `etag` value it read in the `If-Match` header. A 412 or 409 response is returned as `conflict` and the caller reruns the operation from the start. If the service does not return an `etag` (neither in the body nor in the `ETag` header) the connector refuses to write: `unsupported`, `CONCURRENCY_NOT_GUARANTEED`. In that case the blocking and removal capabilities appear disabled in the probe report.

While an update is in progress on the policy (`provisioningState` not finished) no new write is made; the `PROVISIONING_IN_PROGRESS` conflict is returned. Writes to the same policy are queued by the caller on the `azure_front_door:<subscription>:<policy_name>` lane.

Before an add, the rule binding is checked again every time. If the rule is missing, its action is not `Block`, the IPMatch condition is negated, or one of the hostname, method and path conditions is missing or different, the write is rejected with `SCOPE_NOT_BOUND`. Removal does not depend on this check, so our own value can be cleaned up even if the binding changes later.

## Ownership evidence

There is no per-value description field. Therefore:

- A value counts as ours only when the caller gives the `Claimed` flag and `RemoteRef` matches the canonical address (`192.0.2.25/32`).
- If on add the address is already in the list and is not claimed, the result is `foreign` and nothing is written. A wider customer range containing the address also counts as `foreign`.
- Removal takes out only the claimed single value.
- Member listing is not supported (`MEMBER_LISTING_NOT_SUPPORTED`).

## Probing the links

The probe reads the resources the policy is attached to:

- `securityPolicyLinks`: every security policy is read, it is verified that it really points to this WAF policy, and the domains in every association are resolved. The association must carry only this hostname and its path patterns must cover this path.
- `frontendEndpointLinks`: the hostname of the classic endpoint is resolved.
- `routingRuleLinks`: cannot be verified; reported as `LINK_NOT_VERIFIABLE`.

Every link to other hostnames is a `POLICY_SHARED` scope issue. If there is no link to this hostname, `HOST_NOT_LINKED` is reported. If the links cannot be read, `LINKS_NOT_VERIFIED` is reported and the scope is not confirmed. At most 32 attached resources are read.

## Not supported

- Creating rules, conditions or policies, and changing links.
- Rate limit rules (`RateLimitRule`) and actions other than `Block`.
- A negated IPMatch condition (it has allowlist semantics).
- Provider-side expiry. The agent deletes when the duration expires.
- Evidence of denial. The connector provides membership evidence at most.
- Application Gateway WAF policies. This connector is for Front Door policies only.

## Settings

| Key | Format | Description |
|---|---|---|
| `tenant` | GUID | Microsoft Entra tenant ID |
| `subscription` | GUID | Subscription ID |
| `resource_group` | 1-90 characters | Resource group of the policy |
| `policy_name` | Starts with a letter; letters and digits | Name of the WAF policy |
| `rule_name` | Starts with a letter; letters and digits | Name of the custom rule |
| `identity_ref` | `agent://secret/...` | Client ID and client secret |

## What could not be verified

- The REST documentation does not list the `If-Match` header for this resource; there is only the `etag` field in the body. It could not be verified that the Front Door WAF service really rejects a write arriving with a stale `etag` with 412. This behaviour must be tested separately before going live. If it does not reject, automation must be kept off.
- The Front Door documentation does not say whether the `RequestUri` variable includes the query string. If it does, the `Equal /search` condition misses requests with a query (the scope narrows, it does not widen). If requests with a query are to be blocked too, the `RegEx` form must be used.
- Whether an empty `matchValue` list is accepted is not in the documentation. That is why a permanent placeholder value is required in the rule. Deleting the last value is left to the provider's response.
- The error code returned when the value limit is exceeded is not documented. The client checks the limit itself before writing and classifies the provider's 400 response as a general rejection.
- The response to a write arriving during an update in progress (409 and the error code) is not documented. The client sees the update in progress while reading and never attempts the write.
- Whether values are reformatted when stored is not in the documentation. The client treats the forms `192.0.2.25` and `192.0.2.25/32` as equivalent.

## Official documents checked

Check date: 2026-12-18.

- https://learn.microsoft.com/en-us/rest/api/frontdoorservice/webapplicationfirewall/policies/get
- https://learn.microsoft.com/en-us/rest/api/frontdoorservice/webapplicationfirewall/policies/create-or-update
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-custom-rules
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-configure-ip-restriction
- https://learn.microsoft.com/en-us/rest/api/frontdoor/azurefrontdoorstandardpremium/security-policies/get
- https://learn.microsoft.com/en-us/rest/api/frontdoor/azurefrontdoorstandardpremium/afd-custom-domains/get
- https://learn.microsoft.com/en-us/rest/api/frontdoor/azurefrontdoorstandardpremium/afd-endpoints/get
- https://learn.microsoft.com/en-us/rest/api/frontdoor/frontdoor/frontend-endpoints/get
- https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
- https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/async-operations
- https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits
