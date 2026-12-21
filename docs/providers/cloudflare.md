# Cloudflare WAF (`cloudflare`)

Status: local contract passed

This connector has not been tested against a live Cloudflare account. Every behaviour below was proven only against the local contract server `internal/waf/providers/cloudflare/cloudflarefake`.

## Product, plan and customer prerequisite

- Product: Cloudflare WAF custom rules and an account-level custom IP list (custom list, kind `ip`).
- Plan: IP lists exist on the Free, Pro, Business and Enterprise plans. The list count limit is Free 1, Pro/Business 10, Enterprise 1,000; the item limit for the total of all custom lists in the account is Free/Pro/Business 10,000, Enterprise 500,000.
- The connector does not create or modify rules. The customer prepares the following in advance:
  1. An IP list dedicated to this connection.
  2. A single enabled rule with action `block` in the zone's `http_request_firewall_custom` entry point ruleset. The expression must be an `and` conjunction of only four conditions:

     ```txt
     (http.host eq "shop.example.com" and http.request.method eq "GET" and http.request.uri.path eq "/search" and ip.src in $list_name)
     ```

     `==` may be written instead of `eq` and `&&` instead of `and`; the order of the conditions and the parentheses are free. `or`, `not`, a function call, an extra condition or another comparison operator makes the scope unprovable.

## Settings

| Key | Format | Meaning |
| --- | --- | --- |
| `account_id` | 32-digit lowercase hexadecimal | The account holding the list. Queue lane `cloudflare:<account_id>`. |
| `zone_id` | 32-digit lowercase hexadecimal | The zone holding the rule. |
| `list_id` | 32-digit lowercase hexadecimal | The dedicated IP list. |
| `rule_id` | 32-digit lowercase hexadecimal | The blocking rule in the entry point ruleset. |
| `token_ref` | `agent://secret/<name>` | API token in the vault. A plain value is not accepted. |

The key set is exact: a missing or extra key prevents the connection from opening. `Deps.Owner` must be 3-80 printable ASCII characters without spaces; the owner marker is derived from it. `cfg.Mode` is not checked in the connector; the mode gate is in the job layer.

## Minimum permission

- Account: `Account Filter Lists Edit`.
- Zone: `Zone WAF Read`.
- Rule write permission (`Zone WAF Edit`) is not needed and not requested.

`Test` is read-only. If the list metadata can be read `Account Filter Lists Read` counts as proven; if the ruleset can be read `Zone WAF Read` counts as proven. Write permission cannot be proven by a read-only probe (`WRITE_PERMISSION_NOT_VERIFIABLE`); the first add proves it. If a read returns 401/403 the corresponding permission goes into the `Missing` list.

## API

- Root: `https://api.cloudflare.com/client/v4`, authorization `Authorization: Bearer <token>`, `Content-Type: application/json` on requests with a body.
- The connector does not use an SDK. Request shapes were compared with the endpoint definitions in the official API reference and the `cloudflare-go` sample calls there (`client.Rules.Lists.Items.New`, `...Items.Delete`, `...BulkOperations.Get`); because the samples do not state an SDK version, no version was pinned.

| Operation | Wire calls (in order) |
| --- | --- |
| Read | `GET /accounts/{account_id}/rules/lists/{list_id}/items?search=<address>`; continues with `cursor` until `result_info.cursors.after` is exhausted. If there is no exact match, the whole list with `GET .../items?per_page=500`, again until the cursor is exhausted. |
| `Add` | Read → `POST .../items` with body `[{"ip":"<address>","comment":"<owner> <action>"}]` → `GET /accounts/{account_id}/rules/lists/bulk_operations/{operation_id}` (at most 6 polls; at 0.1/0.2/0.4/0.8/1.6 s intervals) → `GET .../items?search=<address>`. |
| `Status` | A single `GET .../bulk_operations/{id}` for the `member.Pending` operation, if any; then a read. |
| `Remove` | `GET .../items?search=<address>` (the whole list if the entry is not found and the member is claimed) → `DELETE .../items` with body `{"items":[{"id":"<entry>"}]}` → polling → `GET .../items?search=<address>`. |
| `Members` | `GET .../items?per_page=500`, until the cursor is exhausted. |
| `Test` | `GET /user/tokens/verify` (on 401/403, `GET /accounts/{account_id}/tokens/verify`) → `GET /accounts/{account_id}/rules/lists/{list_id}` → `GET /zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint`. |

The preview produced by the product is a superset of the offline Cloudflare example in `examples/http-preview.json`: before each add and removal it also shows the whole-list read (`GET .../items?per_page=500`) after the search, and the created item carries the ownership comment `<owner> <action>` in addition to `ip`. The calls of the example appear in the same order; no product test compares the Cloudflare preview with that example, only the reference script `quality/preview.py` is checked against it.

`PUT .../items`, which replaces everything, is not used on any path.

### Why there are two reads

According to the official documentation, `search` on IP lists filters only by text prefix ("IP addresses must start with the provided string"). So the query `search=192.0.2.25` does not return a covering customer range such as `192.0.2.0/24`, or the same IPv6 address stored in a different notation. When the connector finds no exact match, it reads the whole list and compares every item in canonical form before writing and before saying "absent". A truncated, malformed or error page never counts as "absent".

## Quota and rate limit

- The `Test` report gives `Quota{Used: num_items, Limit: 10000}`. Because the plan cannot be read from the API the lowest documented limit is shown, and the quota is shared with all lists in the account (`QUOTA_ACCOUNT_WIDE`).
- If the quota fills up on a write (the bulk operation is `failed` and the error text reports a quota, or the request is rejected with 400/422 for the same reason) the error is `rejected` / `QUOTA_EXCEEDED`.
- The general API limit is 1,200 requests per 5 minutes per user; when exceeded, `429` and `retry-after` are returned. For list item changes there is additionally a limit of 1,000,000 changes and 30,000 requests per 12 hours. Every 429 carrying `Retry-After` is returned as `rate_limited` / `RATE_LIMITED` together with the delay.

## Concurrency model

- Writes are asynchronous bulk operations and only one bulk operation runs per account at a time. The caller must queue the writes on the `cloudflare:<account_id>` lane.
- The connector keeps the unfinished operation it started in memory; before a new write it polls it and, if it is still running, returns `conflict` / `BULK_OPERATION_PENDING` without sending a new request. A retry for the same member in the same direction returns `pending` + `Operation`, not an error.
- Cloudflare rejects a write sent while another client's operation is in progress with `429`. A write 429 that carries no `Retry-After` is mapped to `conflict` / `BULK_OPERATION_PENDING`.
- When the polling budget is used up the result is `pending` + `accepted` + `Operation`. If the job layer hands this value back as `member.Pending`, `Status` polls the operation; if it does not (restart), only membership is read and the result is still correct.
- There is no conditional write when adding an item: if the customer adds the same address between the read and the `POST`, the `POST` overwrites that entry's comment (`UNCONDITIONAL_WRITE`). The window is one request wide.
- There is no version token; list items are added one by one and deleted by entry ID, and customer entries are not rewritten.

## Ownership evidence

- `Deps.Owner + " " + ActionID` is written to the `comment` field of the added item (example `wafvox:demo/test act_01KCA0010099`).
- An item is ours only if it is a single address and its `comment` field starts with `Deps.Owner + " "`. `RemoteRef` is the item ID.
- An item with the same address but a different comment, or any range covering the address (even if it carries our marker), is foreign: it is not written, not claimed and not deleted.
- A second action for the same address reuses our existing entry with the same `RemoteRef`; the comment is not changed.
- `Remove` deletes only if `member.Claimed` is true and the marker is still ours. If the entry is gone it returns `absent` + `removal_checked`; if the comment is no longer ours it returns `present` / `foreign` and nothing is deleted.
- A write whose response is lost returns `unknown` / `RESPONSE_LOST`; the retry reads first, recognizes our entry by its marker and does not write a second time.

## Not supported and limits

- There is no provider-side expiry (`PROVIDER_EXPIRY_NOT_SUPPORTED`); the entry is deleted when the local duration expires.
- Ranges are not added; only a single IPv4 and a single IPv6 address are added. An IPv4-mapped IPv6 address is handled as IPv4.
- The scope check sees only the zone's `http_request_firewall_custom` entry point ruleset. Account-level rulesets, other phases and other zones are not seen (`ZONE_ENTRYPOINT_ONLY`); they are caught only as `LIST_SHARED` through the `num_referencing_filters` count.
- A templated path (`/users/{id}`) cannot be expressed as an exact match; the scope counts as unproven with `PATH_TEMPLATE_NOT_PROVABLE`.
- If the list exceeds 200,000 items (400 pages) the scan stops with `LIST_TOO_LARGE`.
- Scope issue codes: `LIST_NOT_READABLE`, `LIST_NOT_FOUND`, `LIST_KIND_NOT_IP`, `LIST_SHARED`, `RULESET_NOT_READABLE`, `RULESET_NOT_FOUND`, `RULE_NOT_FOUND`, `RULE_DISABLED`, `RULE_NOT_BLOCKING`, `RULE_EXPRESSION_NOT_EXACT`, `RULE_HOST_MISMATCH`, `RULE_METHOD_MISMATCH`, `RULE_PATH_MISMATCH`, `RULE_LIST_NOT_REFERENCED`, `SKIP_RULE_BEFORE`, `PATH_TEMPLATE_NOT_PROVABLE`.

## Error mapping

| Condition | Class / code |
| --- | --- |
| 401, 403 | `auth` / `AUTH_REJECTED` |
| Vault could not be read, token malformed | `auth` / `SECRET_UNAVAILABLE`, `SECRET_INVALID` |
| 429 + `Retry-After` | `rate_limited` / `RATE_LIMITED` |
| 429 without `Retry-After` on a write, known unfinished operation | `conflict` / `BULK_OPERATION_PENDING` |
| 409, 412 | `conflict` / `VERSION_CONFLICT` |
| 408, 5xx | `temporary` / `PROVIDER_UNAVAILABLE` |
| Connection could not be established | `temporary` / `CONNECT_FAILED` |
| Connection dropped during read, body truncated or malformed | `temporary` / `TRANSPORT_FAILED`, `RESPONSE_TRUNCATED`, `RESPONSE_INVALID` |
| Write was sent, response not received or unreadable | `unknown` / `RESPONSE_LOST` |
| Quota | `rejected` / `QUOTA_EXCEEDED` |
| Bulk operation `failed` | `rejected` / `BULK_OPERATION_FAILED` |
| 404, other 4xx, `success: false` | `rejected` / `NOT_FOUND`, `REQUEST_REJECTED` |
| Member invalid or another scope | `rejected` / `MEMBER_INVALID`, `SCOPE_MISMATCH` |

Error texts carry only a fixed code; the provider response body, the token or an address line never enters errors or logs. Every call takes at most 10 s and the response is limited to 1 MiB.

## Local contract server

`cloudflarefake.New(now, WithPrefix(...))` checks the Bearer token, paths, query keys, the `per_page` limit, cursors, body shapes and the content type; `search` filters by text prefix as documented; bulk operations and the "single pending operation" rule are enforced. Controls: `Seed`, `SeedRaw`, `Delete`, `Delay`, `Release`, `FailNext`, `FailWrite`, `FailOperation`, `DropResponse`, `TruncatePage`, `Revoke`, `AccountOwnedToken`, `SetTokenStatus`, `Deny`, `SetQuota`, `PageCap`, `SetScope`, `SetRules`, `SetListKind`, `ExternalReferences`, `Restart`. Readers: `Items`, `Writes`, `Replaces`, `Pending`, `Calls`.

## What could not be verified

- The error code and body of the rejection returned while a bulk operation is pending are not documented. The documentation only says "you will receive a 429"; the client therefore looks at the status and the absence of `Retry-After`, not at a code. If a rate limit 429 carries no `Retry-After` it also counts as `BULK_OPERATION_PENDING`; in both cases the correct behaviour is to retry later.
- Whether a quota overrun is reported on the write request or in the bulk operation result, and the error text, are not documented. The client handles both paths and searches the text for the words `quota`, `exceed`, `maximum`, `limit`; if it does not recognize it the error is still in the `rejected` class.
- Whether the `Account Filter Lists Edit` permission alone is enough to read the list metadata (`GET .../lists/{list_id}`): the reference lists only `Account Filter Lists Read` for this endpoint. If it is not enough, Read must be added to the token as well; `Test` shows this as `LIST_NOT_READABLE`.
- Whether a single address is returned in the list as `192.0.2.25` or as `192.0.2.25/32` (the documentation has both examples) and whether `::` compression is preserved for IPv6 addresses. The client parses both forms and finds an entry it could not find by search through the full scan.
- Whether the `result` field is `[]` or `null` on a search with no match; both count as empty. The documentation example in which the item list is returned in object form (`{"0": {...}}`) was treated as a generation error; the client accepts only an array, and an object becomes `RESPONSE_INVALID`.
- Whether successful asynchronous requests return 200 or 201 (two documentation pages say different things); every 2xx is accepted.
- The default page size on `search` requests; the result is not affected because the client follows the cursor.
- The maximum length of the item `comment` field; the marker is at most 161 characters.
- Which status code account-owned tokens receive on the `/user/tokens/verify` endpoint; a response other than 401/403 is returned as a `Test` error.
- How the `num_referencing_filters` counter counts ruleset rules. The client proves from the expression that the rule is bound to the list; it uses the counter only as a sharing signal (`LIST_SHARED`) when it is greater than 1, and attaches no meaning to the value 0.

## Sources

Checked on: 2026-12-18.

- https://developers.cloudflare.com/waf/tools/lists/lists-api/endpoints/
- https://developers.cloudflare.com/waf/tools/lists/lists-api/ (rate limit section)
- https://developers.cloudflare.com/waf/tools/lists/lists-api/json-object/
- https://developers.cloudflare.com/waf/tools/lists/custom-lists/
- https://developers.cloudflare.com/waf/tools/lists/ (plan and quota table)
- https://developers.cloudflare.com/waf/tools/lists/use-in-expressions/
- https://developers.cloudflare.com/waf/custom-rules/skip/
- https://developers.cloudflare.com/api/resources/rules/subresources/lists/methods/get/
- https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/list/
- https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/create/
- https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/delete/
- https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/bulk_operations/methods/get/
- https://developers.cloudflare.com/api/resources/rulesets/subresources/phases/methods/get/
- https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/
- https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/verify/
- https://developers.cloudflare.com/fundamentals/api/reference/limits/
- https://developers.cloudflare.com/fundamentals/api/reference/permissions/
