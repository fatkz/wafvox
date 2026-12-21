# Policy language

A policy is a signed JSON bundle. The agent validates and compiles the bundle when loading it; nothing is compiled per request.

## Bundle

| Field | Meaning |
|---|---|
| `format` | Bundle format, currently 1 |
| `version` | Version name, written to the decision record as `policy_version` |
| `tenant`, `environment`, `site.id` | Scope. Must be exactly the same as the agent's configured scope |
| `site.hosts` | Protected domain names. A domain name that is not on the list receives 421 |
| `site.origin` | Fixed origin address (https only) and TLS server name |
| `security` | `crs_version` (4.25.0), `paranoia` (1–4), `anomaly_threshold` |
| `routes` | List of routes |
| `serial` | Site-specific increasing sequence number issued by the control service. Absent in the bootstrap bundle |

## Route

| Field | Meaning |
|---|---|
| `id` | `route_id` in the decision record |
| `method`, `path` | Method and path. The path can be fixed or a template with `{name}` segments; a fixed path takes precedence over a template |
| `description` | Optional description, at most 500 characters |
| `session` | `renew` or `revoke`. Renews or revokes the security session when the origin responds successfully |
| `path_params` | Parameter definition for every segment in the template. The names match the template exactly and cannot be multi-valued |
| `headers` | Parameter definitions for selected headers, at most 16. Cookie, authentication and transport headers cannot be selected |
| `body` | `kind` (`json`, `form`, `multipart`), `max_bytes`, `required`, `additional`, `fields`. A `multipart` body also has `files` and an optional `upload` block |
| `response` | `fields` (field paths that may appear in the response) and the optional `statuses`, `media_types`, `max_bytes`, `unchecked` |
| `mode` | `enforce` or `observe` |
| `query` | Parameter definitions |
| `additional_query` | `reject` rejects an undefined parameter with `QUERY_UNEXPECTED`, `allow` ignores it |
| `rules` | Additional rules written in CEL |
| `exclusions` | Rule set exclusions bound to a field and a rule ID, with a reason |

## Parameter

| Field | Meaning | Rule ID and reason code (for `page`) |
|---|---|---|
| `required` | At least one value | `page-required-v1`, `PAGE_REQUIRED` |
| `multi: false` | At most one value | `page-single-v1`, `PAGE_SINGLE` |
| `type: integer` | Integer with no leading zero and no sign prefix | `page-type-v1`, `PAGE_TYPE` |
| `minimum`, `maximum` | Number range | `page-range-v1`, `PAGE_RANGE` |
| `min_length`, `max_length` | Number of characters (code points) | `q-length-v1`, `Q_LENGTH` |
| `enum` | Allowed values | `sort-enum-v1`, `SORT_ENUM` |
| `pattern` | RE2 pattern, full match | `sku-pattern-v1`, `SKU_PATTERN` |
| `deny: control` | Control characters other than tab | `q-control-v1`, `Q_CONTROL` |
| `deny: html_tag` | `<` followed by a letter, `/`, `!` or `?` | `q-html-v1`, `SECURITY_XSS` (security, 403) |
| `deny: prompt_injection` | Text that tries to take over an AI model the field is passed to: instruction override, system prompt extraction, jailbreak personas, chat template tokens, hidden Unicode tag, zero-width or bidi characters, base64 or hex payloads (see [prompt-injection.md](prompt-injection.md)) | `q-prompt-v1`, `SECURITY_PROMPT_INJECTION` (security, 403) |

Forbidden classes are accepted only on `string` parameters and each class at most once per parameter. The class `prompt_injection` marks the field as model input. The check exists only as this class: a rule expression that calls `prompt_injection(…)` is refused with the detail "prompt_injection can be used only as the forbidden class of a field, not in a rule expression".

The `revision` field sets the version suffix of the rule ID. The `purpose` field is the purpose of the parameter in natural language (at most 300 characters); it produces no decision. The `review` field (`true` or absent) offers the parameter for background review: only a `string` parameter in the path, query or body that carries a `purpose` and whose name is not sensitive (for example `password`, `token`, `card`) can be offered, headers never can, and the OpenAPI import never sets it. A parameter that is not offered is never sampled, whatever the organisation's review settings are; see [AI review and privacy](ai-architecture.md).

The `field` field of the decision carries the location: `query.page`, `path.id`, `header.x-api-version`, `body.note`. Header names are case-insensitive, and in the reason code a hyphen becomes an underscore (`X_API_VERSION_RANGE`).

The publishing pipeline, the assistants and the agent's bundle verification are in [policy.md](policy.md).

## Body

| Field | Meaning | Bounds |
|---|---|---|
| `kind` | `json`, `form` or `multipart` | A `GET`, `HEAD` or `OPTIONS` route cannot carry a body definition |
| `max_bytes` | Limit of the whole body. A larger body receives `BODY_TOO_LARGE`, 413 | 1 to 65536 (64 KiB) for `json` and `form`, 1 to 16777216 (16 MiB) for `multipart` |
| `required` | A request without a body receives `BODY_REQUIRED` | |
| `additional` | `reject` or `allow` for undeclared fields | Must be `reject` for `multipart` |
| `fields` | Parameter definitions | At most 128. A `json` or `multipart` field cannot be multi-valued |
| `files` | File definitions, `multipart` only | 1 to 8, required for `multipart` |
| `upload` | Background processing of large uploads, `multipart` only | Optional |

### File

| Field | Meaning | Bounds |
|---|---|---|
| `name` | Name of the multipart part. A letter followed by letters, digits, `_` or `-` | 1 to 64 characters. Unique among files and fields |
| `required` | A request without the file receives `FILE_MISSING` | |
| `types` | Accepted media types | `image/jpeg`, `image/png`. At least one, no duplicates |
| `max_bytes` | Limit of the file content | 1 to the `max_bytes` of the body |
| `max_pixels` | Limit of width × height | 1 to 40000000 |
| `max_width`, `max_height` | Limit of each side in pixels | 1 to 16384 |

All four limits are required; there are no defaults.

### Upload

| Field | Meaning | Bounds |
|---|---|---|
| `async_over_bytes` | A body of at least this size is held; the client receives `202` and a job id | 0 to 16777216 |
| `job_ttl_seconds` | Lifetime of a held upload | 30 to 3600 |

```json
{ "kind": "multipart", "max_bytes": 6291456, "required": true, "additional": "reject",
  "fields": [ { "name": "title", "type": "string", "required": false, "multi": false, "min_length": 1, "max_length": 80, "deny": ["html_tag", "control"] } ],
  "files": [ { "name": "image", "required": true, "types": ["image/jpeg", "image/png"], "max_bytes": 5242880, "max_pixels": 16000000, "max_width": 8000, "max_height": 8000 } ],
  "upload": { "async_over_bytes": 1048576, "job_ttl_seconds": 120 } }
```

## Response

| Field | Meaning | Default and bounds |
|---|---|---|
| `fields` | Field paths that may appear in the response. Names use letters, digits, `_` and `-`; `[]` marks an array, `.` a nested object, for example `items[].id` | Required. 1 to 256 paths, each at most 200 characters, no duplicates |
| `statuses` | Status codes that are expected. A status that is not on the list cannot be inspected | Optional. At most 32 codes between 100 and 599, no duplicates. Without the list only 2xx responses are inspected and other statuses pass untouched |
| `media_types` | Media types that are inspected | Optional. At most 8, each `application/json` or `application/…+json`, no duplicates. Without the list every such type is accepted |
| `max_bytes` | Inspection limit. A longer response cannot be inspected | Default 65536 (64 KiB), ceiling 1048576 (1 MiB) |
| `unchecked` | `forward` passes a response that cannot be inspected, `hold` withholds it | Default `forward` |

```json
{ "fields": ["id", "name", "locale"], "statuses": [200], "max_bytes": 4096, "unchecked": "hold" }
```

The reason codes of both checks and the behaviour of the agent are in [file-and-response-inspection.md](file-and-response-inspection.md).

## Additional rule

```
{ "id": "deep-page", "kind": "validation", "reason": "PAGINATION_DEPTH", "field": "query.page",
  "expr": "size(query[\"page\"]) == 0 || size(query[\"limit\"]) == 0 || int(query[\"page\"][0]) * int(query[\"limit\"][0]) <= 1000" }
```

- The `query` variable is a map from parameter name to list of values. Defined parameters that are absent arrive with an empty list.
- The expression must produce a boolean value. `true` means the rule is satisfied.
- For `kind: security`, `family` and `severity` are required.
- A type error, an unknown variable and an expression over the cost limit are rejected while the bundle is loaded.
- The cost limit also applies while a rule is evaluated: an evaluation that goes over it stops and counts as a failed rule.

## Rule exclusion

```
{ "rule": 932250, "field": "query.q", "reason": "The search text is not executed in a shell.", "expires_at": "2027-03-01T00:00:00Z" }
```

An exclusion applies only to the method and path of that route and only to the stated field. An expired exclusion is skipped at compilation.

```
{ "rule": 942100, "field": "query.q", "when": "plain_text", "reason": "Plain search words are never used in SQL." }
```

With `"when": "plain_text"` the rule is skipped on the field only while every value of the field is plain text: letters, combining marks, digits, spaces and the characters `( ) . ,`. A value with any other character (a quote, a semicolon, a hyphen, a hash, a pipe, an ampersand, a line break, a percent sign) is inspected by the rule as if there were no exclusion. `plain_text` is the only condition; any other value is refused when the bundle is loaded. Agents of earlier versions refuse a bundle that carries `when` and keep their last policy, so remove such exclusions before rolling back to an earlier version.

The field is `query.<name>` for a declared query parameter or `body.<name>` for a declared body field of type `string` (JSON, form or multipart text field). Whole bodies, headers, cookies, undeclared fields and non-text fields cannot be excluded, and the same rule and field may be listed only once. Every other rule keeps inspecting the excluded field, and the excluded rule keeps inspecting every other field.

The starter policy excludes a small set of rules for its three free-text fields (search term, order note, contact message): some of the word-list rules for shell commands (932230, 932235, 932250, 932260, 932340, 932370; never all of them on one field, so a command chain such as `; wget ... | sh` is still refused in each field) and the rule for well-known database names (942140). These fields are never passed to a shell or used as a database identifier, and ordinary words such as "watch" or a brand that shares its name with a sample database were refused in the labelled tuning set. Injection, script and file-path rules stay active for the same fields. Three more exclusions apply only to plain text: the SQL injection library rule 942100 and the command word rule 932235 on the search term, and 932250 on the order note. A search such as `phone case (red)` reads like an SQL expression to the injection library, and product words such as watch are command names; the same text with a quote, a semicolon or another symbol is still inspected by these rules. The measured effect is reported in `docs/performance.md`.

## Rate limit

```
{ "requests": 120, "window_seconds": 60, "key": "address" }
```

A route may carry a `rate_limit` object. Fields:

| Field | Type | Range | Description |
|---|---|---|---|
| `requests` | integer | 1 to 100 000 | maximum requests allowed within the window |
| `window_seconds` | integer | 1 to 86 400 | sliding window duration in seconds |
| `key` | string | `address` or `session` | the subject the counter counts |

When `key` is `address`, IPv4 addresses are counted individually and IPv6 addresses by their /64 prefix. When `key` is `session`, each security session gets its own counter; requests without a session fall back to the address.

The counter uses the shared state store (Valkey) so that two agents behind the same load balancer share one count. When the store is unreachable, each agent falls back to a bounded in-memory counter per agent. The in-memory counter has a fixed key capacity (65 536 keys by default); when the capacity is full the entry whose window ends first is evicted. This means a single agent may admit slightly more requests than the configured limit while the store is down, but it will never stop enforcing entirely and its memory use stays bounded.

A refusal produces `action: rate_limit`, `origin: quota`, `client_status: 429`, `retry_after_seconds` with the number of seconds until the window frees a slot. The `rule_id` is `route-rate-limit-v1`. In observe mode, `action` stays `allow` and `would_action` carries `rate_limit`, with no `client_status` or `retry_after_seconds`.

If the request also fails a validation or security rule, the validation or security refusal takes precedence, but the request still consumes a rate-limit slot.

A rate-limit refusal is not a violation: it never feeds the enforcement counters and never opens a restriction or an incident.

## Decision

The decision fields are the `Decision` schema in `api/decision-v1.yaml`. Rejection status codes: validation 400, security and policy 403. Body and file findings also use 413 (too large), 415 (media type) and 422 (file content). Rate limit: 429 with `Retry-After`.
