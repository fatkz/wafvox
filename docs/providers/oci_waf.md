# Oracle Cloud Infrastructure WAF (`oci_waf`)

Status: local contract passed

This connector has not been run against a live OCI tenancy. The behaviour below was tested only against the local contract server `internal/waf/providers/ociwaf/ociwaffake`.

## Product and version

- Product: OCI Web Application Firewall (regional WAF policies) and network address lists (`NetworkAddressList`, type `ADDRESSES`).
- API version: `20210930`, root `https://waf.<region>.oci.oraclecloud.com/20210930`.
- Official SDK compared against: `oracle/oci-go-sdk` v65.134.0, the `waf` and `common` packages (field names, headers, state values, signature header order). The SDK was not added to the code; the signature is written by hand.
- Only the `oc1` realm (oraclecloud.com) is supported.

## Settings

| Setting | Format | Description |
| --- | --- | --- |
| `region` | such as `eu-frankfurt-1` | Region of the WAF endpoint |
| `compartment_id` | `ocid1.compartment.oc1..…` or `ocid1.tenancy.oc1..…` | The compartment the list must be in |
| `network_address_list_id` | `ocid1.webappfirewallnetworkaddresslist.oc1.…` | Address list dedicated to this connection |
| `policy_id` | `ocid1.webappfirewallpolicy.oc1.…` | WAF policy that uses the list |
| `principal_ref` | `agent://secret/...` | Vault entry holding the JSON value `{"tenancy","user","fingerprint","private_key_pem"}` |

OCID values are validated for format. The private key must be unencrypted RSA (PKCS#1 or PKCS#8, at least 2048 bits). The secret is resolved from the vault on every call.

## Minimum permissions (IAM)

- `read waf-network-address-list` and `use waf-network-address-list` (in the list's compartment)
- `read waf-policy`
- `inspect web-app-firewall`
- `read waf-work-request`

`Test` is read-only; the `use waf-network-address-list` and `read waf-work-request` permissions cannot be proven by the probe.

## Calls on the wire

| Operation | Calls |
| --- | --- |
| Read | `GET /20210930/networkAddressLists/{id}` (the `etag` in the response is kept) |
| Add | Read, `PUT /20210930/networkAddressLists/{id}` with body `{"type":"ADDRESSES","addresses":[…existing ones in the same order…, "<address>/32"]}` and header `if-match: <etag>`, `GET /20210930/workRequests/{opc-work-request-id}`, read again |
| Remove | Read, the same `PUT` (the array with only our own single entry removed), work request polling, read again |
| Test | The list, `GET /webAppFirewallPolicies/{policy_id}`, `GET /webAppFirewallPolicies?compartmentId=…` (all pages) and the other policies in the compartment, `GET /webAppFirewalls?compartmentId=…&webAppFirewallPolicyId=…` |

Signature: `Authorization: Signature version="1",keyId="<tenancy>/<user>/<fingerprint>",algorithm="rsa-sha256",headers="(request-target) host date",signature="…"`. On requests with a body the header list is `(request-target) host date x-content-sha256 content-type content-length`. The signed text is signed with RSA-SHA256 (PKCS#1 v1.5).

The address is written in the form `192.0.2.25/32` or `2001:db8::25/128`. IPv4 and IPv6 are supported.

## Concurrency

- The API replaces the whole list. On every write the connector reads first, sends the `etag` value with `if-match` and keeps the customer entries in order. Without an `etag` it does not write (`ETAG_MISSING`).
- `412 NoEtagMatch` → `conflict / VERSION_CONFLICT`; the job layer reruns the operation from the start.
- While the list is in the `UPDATING` state a second write is not attempted: `conflict / LIST_BUSY`. `409 IncorrectState` is converted to the same code.
- The write returns `202` and `opc-work-request-id`. Until the work request is `SUCCEEDED` and the list is `ACTIVE` the result is `pending` + `accepted`; the operation value is the work request OCID. If `Status` receives this value through `member.Pending` it reads the work request; otherwise it reads only the state and content of the list.
- If the work request is `FAILED` or `CANCELED`, `temporary / WORK_REQUEST_FAILED` is returned.
- If the write response is lost on the way, `unknown / RESPONSE_LOST` is returned.

## Quota and rate limit

- `429 TooManyRequests` → `rate_limited`, the `Retry-After` header is carried.
- The `LimitExceeded` and `QuotaExceeded` error codes → `rejected / QUOTA_EXCEEDED`.
- The limit on the number of addresses in a list cannot be read through the API; the quota field in the report is empty.
- If the client clock drifts by more than five minutes the provider returns `401 NotAuthenticated` → `auth / AUTH_REJECTED`.
- `404 NotAuthorizedOrNotFound` → `rejected / NOT_AUTHORIZED_OR_NOT_FOUND` (OCI does not distinguish lack of authorization from absence).

## Ownership evidence

A network address list carries no per-entry note or owner field. Therefore:

- An entry counts as ours only if the job layer gave the `Claimed` flag and the entry is exactly the same single address.
- A single entry read without `Claimed` has `unknown` ownership; an entry that already existed during `Add` and every wide range covering the address count as `foreign`, are not claimed and are not deleted.
- `Members` is not supported: `unsupported / MEMBER_LISTING_NOT_SUPPORTED`.
- The provider has no per-entry expiry time; expiry is tracked only locally.

## Scope probe

`Test` does not return `scope_ok` without proving all of the following:

1. The list is in the `compartment_id` compartment, its type is `ADDRESSES` and its state is `ACTIVE`.
2. The policy is `ACTIVE` and uses the list in only one rule, inside `requestAccessControl`.
3. The rule's action is a `RETURN_HTTP_RESPONSE` returning 4xx or 5xx.
4. The condition (JMESPath) is exactly the `&&` conjunction of four terms: `http.request.host == '<hostname>'` or `i_equals(http.request.host, '<hostname>')`, `http.request.method == '<method>'`, `http.request.url.path == '<path>'`, `address_in_network_address_list(connection.source.address, ['<list>'])`. `||`, `!`, an extra term or a second list breaks the scope.
5. No other policy in the compartment mentions the list (at most 50 policies are inspected; more counts as a scope issue).
6. The policy is attached to an `ACTIVE` firewall in the same compartment.

## Not supported

- Lists of type `VCN_ADDRESSES` and the `vcn_address_in_network_address_list` condition.
- Realms other than `oc1`.
- Checking whether policies in other compartments use the list.
- Rule order: whether an allow rule that runs earlier disables the block is not examined.
- Adding ranges (CIDR) and listing the entries that belong to us.

## What could not be verified

- The IAM resource type names (`waf-network-address-list`, `waf-policy`, `web-app-firewall`, `waf-work-request`) could not be verified from the official permission table.
- Whether the `GET` response shows the new addresses while the list is `UPDATING`; in that state the connector does not trust the content and returns `pending`.
- The maximum number of addresses in a list and the exact error code returned on overrun.
- It is documented that the real API accepts a write without `if-match`; the local server is deliberately stricter and rejects a write without the header.

## Official documents consulted (2026-12-18)

- https://docs.oracle.com/en-us/iaas/Content/WAF/NetworkAddressLists/update_network-address-list.htm
- https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm
- https://docs.oracle.com/en-us/iaas/Content/API/References/apierrors.htm
- https://docs.oracle.com/en-us/iaas/Content/WAF/Concepts/understanding_conditions.htm
- https://github.com/oracle/oci-go-sdk (v65.134.0; `waf/network_address_list_addresses.go`, `waf/update_network_address_list_request_response.go`, `waf/get_network_address_list_request_response.go`, `waf/web_app_firewall_policy.go`, `waf/access_control_rule.go`, `waf/action.go`, `waf/work_request.go`, `common/http_signer.go`)

The page `https://docs.oracle.com/en-us/iaas/api/#/en/waf/20210930/` is loaded by script, so its content could not be read; the field names were taken from the SDK source.
