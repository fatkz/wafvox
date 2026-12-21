# Fastly Edge ACL connector

Status: local contract passed

Provider ID `fastly_edge_acl`, package `internal/waf/providers/fastly`, local protocol server `internal/waf/providers/fastly/fastlyfake`. No call was made against a live Fastly account. Everything below rests on testing the client, written from the official documentation, against the local server.

## Product and minimum plan

- Product: Fastly CDN (VCL) service, versionless access list (Edge ACL) entries.
- Plan: the documents checked state no separate plan requirement for access lists. Because the API gives no plan information the report leaves the plan field empty.
- The list, the condition that uses it and the response object bound to the condition must be defined in the service's active version. List entries are versionless; no new version is activated for adds and removals.

## What the customer must prepare

In the service's active version:

1. An access list dedicated to this connection. Its name must contain only letters, digits and underscores.
2. A condition of type `REQUEST` whose statement is exactly the `&&` conjunction of these four conditions:

```
client.ip ~ wafvox_blocklist && req.http.host == "shop.example.com" && req.method == "GET" && req.url.path == "/search"
```

3. A response object whose `request_condition` field points to this condition, which carries no cache condition and whose status code is between 400 and 499.

An extra condition, `||`, negation (`!~`) or a regular-expression path match makes the scope unprovable. Another condition, VCL snippet or custom VCL file using the list is a `LIST_SHARED` scope issue; a custom main VCL file is a `CUSTOM_VCL_PRESENT` scope issue.

The `condition_id` setting is the name of the condition. Fastly identifies conditions by name; there is no separate ID field.

The connector does not create a list, condition, response object or version.

## Minimum permissions

The API token must be in the `global` scope and able to access this service. The probe reads the token's `scope` and `services` fields with `GET /tokens/self`: if the scope has no `global`, or the token is limited to other services, it reports this as a missing permission. That the user role in the account allows writing cannot be proven by a read-only probe; it is tested on the first write.

## Authentication

`token_ref` points to the API token in the vault. The connector resolves the token from the vault again on every operation, does not keep it in memory and sends it in the `Fastly-Key` header. Leading and trailing whitespace is trimmed; a value containing whitespace or a control character is rejected with `SECRET_INVALID` and the network is not touched.

## API version and calls

The Fastly API is versionless; the root is `https://api.fastly.com`. No comparison was made with the official Go client (`fastly/fastly-go`); only the REST reference was followed.

| Operation | Call |
|---|---|
| Read | `GET /service/{service_id}/acl/{acl_id}/entries?direction=ascend&page=N&per_page=100&sort=created`, the next page after every full page |
| Add | `POST /service/{service_id}/acl/{acl_id}/entry`, body `{"ip":"192.0.2.25","subnet":32,"negated":0,"comment":"<owner marker>"}` |
| After add | `GET /service/{service_id}/acl/{acl_id}/entry/{acl_entry_id}` |
| Remove | `DELETE /service/{service_id}/acl/{acl_id}/entry/{acl_entry_id}`, then all pages are read again |
| Token scope | `GET /tokens/self` |
| Active version | `GET /service/{service_id}`, the one with `active: true` in `versions` |
| Binding probe | `GET /service/{service_id}/version/{n}/acl`, `/condition`, `/response_object`, `/snippet`, `/vcl` |

IPv6 addresses are written with `subnet: 128`. IPv4-mapped IPv6 addresses are written as IPv4.

If a page returned exactly 100 entries the next page is requested as well. A failed or partially received page is an error and never counts as "absent". If an entry belonging to another list or service is returned the response is rejected.

## Quota and rate limit

- An access list holds at most 1000 entries by default. Because the limit can be raised by the support team the connector does not reject the write in advance. If the provider returns 400 while the list has reached 1000 entries `QUOTA_EXCEEDED` is returned, otherwise `REQUEST_REJECTED`. The report gives the number of entries used and the default limit.
- Write calls are limited to 1000 per hour per user and read calls to 6000 per minute. On a 429 response, `Retry-After` if present, otherwise the reset time in the `Fastly-RateLimit-Reset` header, is returned as the delay.
- Response reading is limited to 1 MiB. At most 500 pages are read.

## Concurrency model

Entries are added and deleted one by one; the list is not written wholesale. Fastly gives no version token on these endpoints and states that concurrent writes to the same service can lead to lost updates. For that reason writes to the same service are queued by the caller on the `fastly_edge_acl:<service_id>` lane. If the provider returns 409 (for example because the same address was added in between) a `conflict` error is returned and the caller reruns the operation from the start. If the entry to delete was deleted by someone in between, 404 counts as "gone" and it is verified by reading the list again.

## Ownership evidence

`<agent ID> <action ID>` is written to the `comment` field of every entry, for example `wafvox:demo/test act_01KCA0010099`. An entry counts as ours only if its comment starts with `<agent ID>` and a space.

- If on add a marked entry already exists nothing is written and the entry's ID is returned. This makes repeating a write whose response was lost safe.
- A single entry without the marker, or a wider customer range containing the address, counts as `foreign`; it is not claimed and not deleted.
- If the narrowest entry covering the address is the customer's negated (`negated: 1`) entry the add is rejected with `CUSTOMER_EXCEPTION`. An exception defined by the customer is not overwritten.
- Removal deletes only an entry that is marked, single and claimed by the caller. If `RemoteRef` points to another address or to an entry without the marker nothing is deleted.
- Member listing is supported: marked single entries are returned with their IDs.

## Evidence level

List membership alone is not evidence of denial. The connector never reports denial evidence in any operation; it provides membership evidence at most (`ENFORCEMENT_NOT_OBSERVED`). That the denial is really applied is shown at configuration level by the condition and response object check in the probe. The real behaviour at the edge is not observed.

If the created entry cannot be read again immediately the add returns the `pending` state and the operation marker `entry:<id>`. The next status query gives `pending` until the entry is visible and `present` once it is. If the operation marker was lost the status is read from the list alone.

## Not supported

- Compute services and denial logic implemented only with custom VCL. These cannot be proven.
- Creating and activating a list, condition, response object or version.
- Writing a range (a non-single subnet) or a negated entry.
- Provider-side expiry. The agent deletes when the duration expires.
- Parsing the generated VCL (`generated_vcl`).

## Settings

| Key | Format | Description |
|---|---|---|
| `service_id` | Letters and digits, 10-64 characters | Service ID |
| `acl_id` | Letters and digits, 10-64 characters | ID of the access list |
| `condition_id` | 1-255 printable characters | Name of the deny condition |
| `token_ref` | `agent://secret/...` | API token |

## What could not be verified

- The paging metadata of the entry list response (a total count or a `Link` header) is not in the documentation. The client looks only at whether a page is full. A deletion that happens while pages are being read can cause an entry to be skipped. Because writes are queued on the lane this is possible only with manual changes the customer makes at the same moment.
- The maximum allowed value for `per_page` is not in the documentation. The client uses 100.
- The type of the `negated` and `subnet` fields in responses (number or text) is not consistent in the documentation. The client reads both.
- The response to adding the same address a second time is not documented. The local server returns 409. Because the client reads the list before every write this is seen only with adds that happen in between.
- The HTTP code returned when the entry limit is exceeded is not in the documentation; only the error text (`Exceeding max ACL entries`) is. The client does not look at the text.
- How a list name containing a space is named in VCL is not in the documentation. Such a name is an `ACL_NAME_NOT_PROVABLE` scope issue.
- The name of the read-only scope (`global:read`) and whether it is enough to read list entries is not stated in the documents checked. The client considers only the `global` scope sufficient.
- Exactly how the ACL match in the condition statement (`client.ip ~ list_name`) appears in the generated VCL together with the response object was not analysed. The evidence rests on the condition and response object records.

## Official documents checked

Check date: 2026-12-18.

- https://www.fastly.com/documentation/reference/api/
- https://www.fastly.com/documentation/reference/api/acls/acl-entry/
- https://www.fastly.com/documentation/reference/api/acls/acl/
- https://www.fastly.com/documentation/reference/api/auth-tokens/
- https://www.fastly.com/documentation/reference/api/auth-tokens/user/
- https://www.fastly.com/documentation/reference/vcl/variables/client-request/req-url-path/
- https://www.fastly.com/documentation/reference/api/services/service/
- https://www.fastly.com/documentation/reference/api/services/version/
- https://www.fastly.com/documentation/reference/api/vcl-services/condition/
- https://www.fastly.com/documentation/reference/api/vcl-services/response-object/
- https://www.fastly.com/documentation/reference/api/vcl-services/snippet/
- https://www.fastly.com/documentation/reference/api/vcl-services/vcl/
- https://www.fastly.com/documentation/guides/security/access-control-lists/about-acls
- https://www.fastly.com/documentation/guides/security/access-control-lists/manually-creating-access-control-lists
- https://docs.fastly.com/products/network-services-resource-limits
