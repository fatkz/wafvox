# Akamai Client Lists (`akamai_client_lists`)

Status: local contract passed

This connector has not been run against a live Akamai account. The behaviour below was tested only against the local contract server `internal/waf/providers/akamai/akamaifake`.

## Product and version

- Product: Akamai Client Lists (a list of type IP) and the App & API Protector / Kona custom rule that uses the list through a `clientListMatch` condition.
- API: Client Lists API v1 (`/client-list/v1`) and the read-only Application Security API v1 (`/appsec/v1`).
- Official SDK compared against: `akamai/AkamaiOPEN-edgegrid-golang` v15.1.0 (`pkg/clientlists`, `pkg/edgegrid`, `pkg/appsec`). Paths, body fields, activation statuses and the EdgeGrid signature were taken from this source. The SDK was not added to the code; the signature is written by hand.

## Settings

| Setting | Format | Description |
| --- | --- | --- |
| `contract` | Letters, digits, `_`, `-` | Contract ID of the list |
| `group` | Positive integer | Group ID of the list |
| `list_id` | `123456_AD` | IP list dedicated to this connection |
| `network` | `STAGING` or `PRODUCTION` | The single network this connection activates |
| `policy` | `abcd_123456` | Security policy that uses the list in its blocking rule |
| `edgegrid_ref` | `agent://secret/...` | Vault entry holding the JSON value `{"host","client_token","client_secret","access_token"}` |

The `host` value must end with `.akamaiapis.net`; this check is skipped only when a local endpoint is supplied. A connection cannot activate both networks; separate connections are created for STAGING and PRODUCTION and their queue lanes are separate (`akamai_client_lists:<contract>:<network>`).

## Minimum permissions (API client)

- Client Lists: read and write (`client-list:READ`, `client-list:WRITE`)
- Application Security: read-only (`appsec:READ`)

`Test` is read-only; write permission cannot be proven by the probe.

## Calls on the wire

| Operation | Calls |
| --- | --- |
| Read | `GET /client-list/v1/lists/{list_id}?includeItems=true` |
| Add | Read, `POST /client-list/v1/lists/{list_id}/items` with body `{"append":[{"value","description","expirationDate","tags":[]}],"update":[],"delete":[]}`, `POST /client-list/v1/lists/{list_id}/activations` with body `{"action":"ACTIVATE","network":"<network>","comments":"<marker>","notificationRecipients":[],"siebelTicketId":""}`, read again |
| Status | Read; if the item is not active on the network, `GET /client-list/v1/lists/{list_id}/environments/{network}/status` |
| Remove | Read, `POST …/items` with body `{"append":[],"update":[],"delete":[{"value"}]}`, `POST …/activations`, read again |
| Test | The list, `GET /appsec/v1/configs`, `GET …/configs/{c}/versions/{v}/security-policies`, `GET …/security-policies/{policy}/custom-rules`, `GET …/configs/{c}/custom-rules`, `GET …/custom-rules/{id}` for every rule, `GET …/security-policies/{policy}/ip-geo-firewall` |

Signature: `Authorization: EG1-HMAC-SHA256 client_token=…;access_token=…;timestamp=<yyyyMMddTHH:mm:ss+0000>;nonce=<uuid>;signature=<base64>`. The signed data is the tab-joined method, scheme, host name, path and query, an empty header field, the SHA-256 digest of the `POST` body (first 131072 bytes) and the unsigned authorization header. The key is the base64 form of `HMAC-SHA256(client_secret, timestamp)`.

The address is written in bare form (`192.0.2.25`, `2001:db8::25`). IPv4 and IPv6 are supported.

## Activation and timing

- A change is not in effect until it is activated on the configured network. The result is `pending` + `accepted` until the version containing the item is active on the network; the operation value has the form `activation:<activationId>`.
- The active status value in the API is `ACTIVE` (the name `ACTIVATED` from the task description does not exist in the API). The pending status is `PENDING_ACTIVATION`.
- An item counts as active on the network if `<network>ActiveVersion >= createdVersion`. A removal counts as proven when the network's active version equals the latest version of the list and the status is `ACTIVE`.
- If the remaining time of the membership does not exceed 10 minutes nothing is written: `unsupported / ACTIVATION_NOT_TIMELY`. Only the local restriction is applied.
- If the activation request returns a status other than `ACTIVE` or `PENDING_ACTIVATION` (awaiting approval, `FAILED`, `DEACTIVATED`) the added entry is deleted again and `ACTIVATION_NOT_TIMELY` is returned as well.
- If the add is applied and the response is lost (`unknown / RESPONSE_LOST`), a repeated `Add` recognizes the entry by its marker, does not add it a second time and only requests the missing activation.
- `Status` is read-only. If the entry is in the list but not active on the network and there is no pending activation either, it returns `pending` + `none`; the job layer completes the activation by rerunning the `Add` or `Remove` operation.
- Activation publishes the whole latest version of the list. The list must be dedicated to this connection; manual changes that the customer has not activated are published together with our activation.

## Concurrency

Client Lists updates have no concurrency token; add and remove write a delta and do not touch customer entries. A `409` response (for example while another activation is in progress) is returned as `conflict / VERSION_CONFLICT` and the operation is rerun.

## Quota and rate limit

- `429` → `rate_limited`; the `Retry-After` header is used, otherwise the `X-RateLimit-Next` time.
- If the `type` URL of a `400`, `403`, `413` or `422` response contains `limit`, `quota` or `exceed` → `rejected / QUOTA_EXCEEDED`.
- `401` and `403` → `auth / AUTH_REJECTED` (wrong key, revoked client, clock skew).
- The item count quota cannot be read through the API; the quota field in the report is empty.
- If the number of items read does not match `itemsCount`, `temporary / PARTIAL_READ` is returned and nothing is written.

## Ownership evidence

`<owner marker> <action ID>` is written to the `description` field of every item (example: `wafvox:demo/test act_01KCA0010099`). An item counts as ours only if its description starts with `<owner marker> ` and its value is a single address.

- A single entry with a different description and every range covering the address count as `foreign`; they are not claimed and not deleted.
- `Remove` deletes only an item for which `Claimed` was given and whose marker is still ours.
- `Members` lists the marked single items.
- The end time of the membership is written to the `expirationDate` field, but because its effect on the network could not be verified the connector does not rely on provider expiry (`provider_expiry: false`).

## Scope probe

`Test` does not return `scope_ok` without proving all of the following:

1. The list is in the configured contract and group, its type is `IP`, and it is not read-only or deprecated.
2. The policy exists in a security configuration version that is active on the configured network.
3. In that configuration there is a single custom rule using the list and its action in the policy is `deny` or `deny_custom_…`.
4. The rule uses the `AND` operation and has exactly four conditions: `clientListMatch` (only this list, positive match, XFF off), `hostMatch`, `requestMethodMatch`, `pathMatch` (each single-valued and positive).
5. The rule is not expired, its sampling is not below one hundred percent, and on a PRODUCTION connection it is not `stagingOnly`.
6. The policy's IP/Geo firewall does not use the list.

## Not supported

- List types other than IP (GEO, ASN, TLS fingerprint, file hash).
- Activating two networks from a single connection.
- Checking whether other security configurations use the list.
- Adding ranges (CIDR).

## What could not be verified

- The Client Lists API pages on `techdocs.akamai.com` could not be read because they redirected to a sign-in page; the Client Lists paths and fields were taken from the official Go SDK source.
- The status value the API returns when activation requires approval. The SDK defines only the values `INACTIVE`, `PENDING_ACTIVATION`, `ACTIVE`, `DEACTIVATED`, `MODIFIED`, `PENDING_DEACTIVATION`, `FAILED`; the connector treats every value other than `ACTIVE` and `PENDING_ACTIVATION` as "will not activate in time".
- The real duration of an activation; the 10-minute threshold is a conservative assumption.
- The `expirationDate` format (RFC 3339 UTC is sent) and whether an expired item leaves the network without a new activation.
- The values of the per-item `stagingStatus` and `productionStatus` fields; the connector uses the version comparison instead.
- The `environments/{network}/status` response for a list that has never been activated (`404` and an empty status both count as "nothing pending").
- Whether a second request returns `409` while an activation is in progress, and the `type` URL returned on quota overrun.
- Whether the Client Lists API sends `Retry-After` or `X-RateLimit-Next` on a `429` response; the connector reads both.
- The shape of the response for custom rule actions in a policy: the official example shows the object `{"customRules":[{"id",…}]}`, the SDK test data shows an array with a `ruleId` field; the connector reads both.

## Official sources consulted (2026-12-18)

- https://pkg.go.dev/github.com/akamai/AkamaiOPEN-edgegrid-golang/v10/pkg/clientlists (the reference in the provider profile)
- https://github.com/akamai/AkamaiOPEN-edgegrid-golang (v15.1.0, 2026-12-01; `pkg/clientlists/client_list.go`, `pkg/clientlists/client_list_activation.go`, `pkg/edgegrid/signer.go`, `pkg/edgegrid/config.go`, `pkg/appsec/custom_rule.go`, `pkg/appsec/custom_rule_action.go`, `pkg/appsec/ip_geo.go`, `pkg/appsec/configuration.go`, `pkg/appsec/security_policy.go`)
- https://github.com/akamai/akamai-apis (`apis/appsec/v1/schemas/custom-rule.yaml`, `apis/appsec/v1/examples/custom-rule.json`, `custom-rule-actions.json`, `ip-geo-firewall-get-200.json`)
- https://techdocs.akamai.com/client-lists/reference/api (could not be opened, redirected to a sign-in page)
