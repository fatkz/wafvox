# Endpoint policies

A typed policy determines which method, which path, which parameter and which body are accepted for a site. The policy is edited from the panel or the management API, compiled and signed in the control service, and distributed to the agents gradually. The agent does not apply a bundle without verifying it; on an invalid bundle it keeps the running version.

The full reference of the bundle and route fields is in [policy-language.md](policy-language.md). This document describes the editing, preview and publishing pipeline. All endpoints are under `/api/v1/orgs/{org}/sites/{site}/policy` and follow the rules of the [management API](management-api.md) (session, CSRF, role, tenant isolation).

## Route model

Every route consists of the following fields.

| Field | Meaning |
|---|---|
| `id` | Route ID, for example `search-v1`. Used in decision records and rule IDs. |
| `method`, `path` | Method and path template. Template segments have the form `{name}`, for example `/products/{id}`. |
| `mode` | `enforce` blocks a violation, `observe` only records it. |
| `path_params` | Type definition for every segment in the template. Must match the names in the template exactly. |
| `query`, `additional_query` | Query parameters, and whether undefined parameters are `reject`ed or `allow`ed. |
| `headers` | Selected headers to inspect. Cookie, authentication and transport headers cannot be selected. |
| `body` | `json`, `form` or `multipart` body, byte limit, whether it is required, fields and the additional-field policy. A `multipart` body also carries `files` (image uploads with type, size and pixel limits) and an optional `upload` block for uploads that are held and processed in the background. |
| `response` | `fields`: field paths that may appear in the response, for example `items[].id`. Optional `statuses`, `media_types`, `max_bytes` and `unchecked` control which answers the agent inspects in line and what happens to an answer it cannot inspect. |

Every parameter defines a name, a type (`string`, `integer`, `number`, `boolean`), whether it is required, multiple values, a character limit, a number range, allowed values, a pattern, a forbidden content class (`html_tag`, `control`), a `purpose` in natural language and an optional `review` flag that offers a described text parameter for background review. The violation reason code is produced from the name and the kind of check: for `page` a range violation is `PAGE_RANGE`, for the `X-Api-Version` header a type violation is `X_API_VERSION_TYPE`. The `field` field of the decision also carries the location: `query.page`, `path.id`, `header.x-api-version`, `body.note`.

File and response fields are described in [policy-language.md](policy-language.md); how the agent applies them is in [file-and-response-inspection.md](file-and-response-inspection.md).

### Path resolution

- A fixed path always takes precedence over a template: `/products/featured` and `/products/{id}` can be defined together.
- Two templates that match the same shape in the same method (`/products/{id}` and `/products/{sku}`) are rejected at compilation.
- A path segment cannot be empty; an extra trailing segment or slash does not match.
- Percent-encoding in the path is accepted only for non-ASCII UTF-8 text (`/reviews/caf%C3%A9`). An encoded ASCII character, a slash, a dot segment, a control character and invisible direction-changing characters are rejected with `PATH_MALFORMED`. This way the agent and the application router cannot interpret the same path differently.
- A repeated query parameter is not lost. If a single-valued parameter arrives twice it is rejected with the `…_SINGLE` reason.

## Draft

Every site has a single draft. The draft carries a `revision` number, and every write request sends the number it read. If the number is stale the request receives `409 DRAFT_CHANGED`, so changes made by two people at the same time do not overwrite each other.

| Request | Purpose |
|---|---|
| `GET /draft` | Reads the draft. |
| `PUT /draft/routes/{route}` | Adds or changes the route. |
| `DELETE /draft/routes/{route}` | Deletes the route. |
| `PATCH /draft/security` | Changes the rule set sensitivity and the anomaly threshold. |
| `POST /draft/modes` | Sets `observe` or `enforce` for several routes at once. |
| `POST /draft/routes` | Adds or changes several routes in one change. |

`POST /draft/modes` takes `{ "revision": 12, "mode": "observe", "routes": ["search-v1", "login-v1"] }` and answers `{ "changed": 1, "draft": { … } }`. All listed routes change in one transaction with one audit entry (`change: bulk_mode`, the mode, the number of changed routes and their IDs), or none changes: an ID that is not in the draft is refused with `404 ROUTE_UNKNOWN` and the `route_id`, a stale revision with `409 DRAFT_CHANGED`, an empty, duplicate or malformed list with `400 ROUTES_INVALID`, another mode with `400 MODE_INVALID`. Routes that already use the mode are not counted; when none changes, no revision and no audit entry are written. Nothing is published: the change takes effect when a version is built and rolled out. In the panel, the routes tab selects routes with check boxes (one box selects every route in the current search result) and shows how many changed.

`POST /draft/routes` takes `{ "revision": 12, "routes": [ { … }, { … } ] }` with 1 to 16 routes and answers the draft. Every listed route is added, or replaces the route with the same ID, in one transaction with one revision and one audit entry (`change: upsert_group` and the route IDs), or nothing is saved: a route that does not compile or that answers the same method and path as another route is refused with `400 ROUTE_INVALID` and its detail, an empty list, more than 16 routes or an ID listed twice with `400 ROUTES_INVALID`, a stale revision with `409 DRAFT_CHANGED`. The panel uses it to save one endpoint that covers several methods.

On every write the whole draft is validated and compiled. A type mismatch (a character limit on an integer, a number range on text, a reversed range, an unknown type, a path field that is not in the template, a pattern that does not compile, a conflicting route) is rejected with `400 ROUTE_INVALID` and nothing is saved. Rule expressions are compiled once at this stage; nothing is compiled per request.

### Plain-language draft assistant

`POST /assist/text` suggests a typed draft from a plain English description. The assistant is rule-based; it uses no model or API key, runs no code from the text and saves nothing.

```json
{ "text": "Product search. q is required and single-valued. Accept 1–100 characters. Allow letters, quotes and the plus sign. Do not accept HTML tags. page is an optional integer in the range 1–100. In the result every product in the items array may contain only id, name and price.",
  "id": "search-v1", "method": "GET", "path": "/search" }
```

The `draft.understood` list in the response gives every understood phrase with its position in the source text, and the `draft.unsupported` list gives every phrase that was not understood with a reason. Phrases that cannot be turned into a measurable constraint, such as "q should be safe", are not counted as understood. The `route` field is a suggestion that can be saved with `PUT /draft/routes/{route}`; the decision to save belongs to the user.

A route has exactly one method (`method` in the route, `internal/policy/policy.go`), and a bundle refuses two routes with the same method and path. An endpoint that covers several methods is therefore a group of routes with the same path and fields. `POST /assist/text` builds such a group when the request names the methods, and it merges parameters that were entered by hand:

```json
{ "text": "Item list. q is required, 1 to 100 characters. page is an optional integer from 1 to 100.",
  "id": "items-v1", "path": "/items/{id}", "methods": ["GET", "DELETE"],
  "params": [ { "in": "path", "param": { "name": "id", "type": "integer", "required": true, "minimum": 1 } },
              { "in": "query", "param": { "name": "q", "type": "string", "max_length": 20 } } ],
  "remove": [ { "in": "query", "name": "page" } ] }
```

- `methods` holds 1 to 7 different methods out of `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `PATCH` and `OPTIONS` (`400 METHODS_INVALID` otherwise). With `methods` the text may be empty: the routes are then defined by the hand-entered parameters alone. Without `methods` the request and the answer are as before.
- `params` lists hand-entered parameters with their place (`path`, `query`, `header` or `body`). A hand-entered parameter replaces the one the text produced with the same name and place (header names are compared without case); `remove` leaves out parameters the text produced. A place that is not one of the four, a missing parameter, the same name and place twice, more than 128 entries or a removal without a name is refused with `400 PARAMS_INVALID`. Body fields form a JSON body of at most 64 KiB that refuses undeclared fields.
- The answer carries `params`, the merged list with `source` `text` or `hand`, and `routes`, one entry per method in the order of the request: `method`, `id`, the compiled `route` or `null` with a `detail`, and `replaces` when the draft already holds a route with this ID. With one method the route keeps the given ID; with several the method is put in front of the version suffix (`items-v1` becomes `items-get-v1` and `items-delete-v1`), or appended when the ID has no such suffix.
- Every method is validated on its own with the rules of the policy model. A body field is refused on `GET`, `HEAD` and `OPTIONS`, a field offered for review on `HEAD` and `OPTIONS`, and a method whose path is already answered by another route of the draft is refused with the ID of that route. The other methods of the group stay valid.
- Nothing is written. The group is saved with `POST /draft/routes`.

In the panel, "Add a route from text" on the Endpoints screen is this flow: the path, the route ID and the methods as check boxes; the description, which may stay empty; a parameter list in which the parameters read from the description can be changed or removed and own parameters added (name, place, type, required, length or number range, allowed values); and a preview that lists one route per chosen method with its ID and, after "Check and preview", whether it can be saved and why not. The group is saved in observe mode only when every listed route is valid. In the detail panel of a route, "Rate limit enabled" with its requests, window and key is saved to the draft with "Save the rate limit".

Semantic questions such as "Is this a product name?" are not this assistant's job. Type, length and schema conditions are kept in the policy, semantic evaluation in a separate component (stage 11).

### OpenAPI import

`POST /import/openapi` converts an OpenAPI 3.0 or 3.1 or a Swagger 2.0 document (JSON or YAML, at most 1 MiB) into routes. The panel offers the same flow on the Endpoints screen ("Import OpenAPI / Swagger": upload or paste, preview, apply to the draft); CI jobs use `scripts/openapi-sync.sh` (`docs/ci-sync.md`).

```json
{ "document": "openapi: 3.0.3\n…", "apply": false }
```

- `apply: false` only previews: the routes that would be produced, `unsupported` (unsupported parts) and `conflicts` (routes that conflict within the document or with the draft) are returned.
- With `apply: true` and `revision` the non-conflicting routes are added to the draft. Imported routes start in `observe` mode.
- Only in-document `#/…` references are resolved. A remote reference (`http`, `https`, `file`, relative file) is never downloaded under any circumstances; it is shown as `remote_ref` and that part is skipped.
- Cookie parameters, multipart bodies, `oneOf`/`anyOf`/`allOf`, nested body fields and fractional limits are shown in the `unsupported` list.
- The response names the source in `format` (`openapi` or `swagger`) and `format_version`. A Swagger 2.0 document is converted to the same result: `basePath` is put in front of every path; `query`, `path` and `header` parameters keep their type, limits, pattern and allowed values; an array parameter is taken only with `collectionFormat: multi` (repeated query parameter or form field), other collection formats are shown as `array_style_not_supported`; a `body` parameter becomes a JSON body when `consumes` (of the operation, otherwise of the document) is absent or lists `application/json`, and `formData` parameters become a form body (undefined form fields refused unless a field was skipped) when `consumes` is absent or lists `application/x-www-form-urlencoded`; other content types and `type: file` are shown as `media_type_not_supported`. `#/definitions`, `#/parameters` and `#/responses` references are resolved inside the document; remote references are only reported. Swagger 1.x, OpenAPI 4 and documents declaring both `swagger` and `openapi` are refused with `DOCUMENT_INVALID`.
- The work is bounded: at most 2000 routes are read (the rest of the document is skipped with one `limit_exceeded` finding), at most 32 media types are read from a `consumes` or `produces` list, unsupported content types are reported once per operation, and `unsupported` and `conflicts` hold at most 1,000 findings each; `truncated: true` in the response says that findings were dropped. A document whose shared references would expand to too much work, or that has a key longer than 1 KiB, is refused with `DOCUMENT_INVALID`; a `$ref` longer than 1 KiB is reported as `ref_unresolved`, a media type longer than 255 characters is never used, and the pointer and detail of every finding are cut to 512 bytes. The document is converted before the draft is locked, so a slow document never holds the draft.
- Three extensions are read so that an exported document imports back unchanged: `x-wafvox-id` on an operation sets the route id when it is a valid id not used yet, `x-wafvox-additional-query: allow` keeps undefined query parameters allowed, and `x-wafvox-deny` on a string schema sets the forbidden content classes. `x-wafvox-mode` is informational; the mode always comes from the request.

### OpenAPI export

`GET /export/openapi` (`policy.read`) returns the draft as an OpenAPI 3.1 document, `?version=<id>` a built version, `?format=yaml` YAML instead of JSON. Details and what the export leaves out are in `docs/ci-sync.md`.

### Promotion between environments

`POST /promote` (`policy.write`) copies the routes and the security settings (paranoia level, anomaly threshold) of this site into the draft of a site in another environment of the same organisation. The panel offers it on the Versions tab ("Promote").

```json
{ "source": "draft", "target_site_id": "…", "apply": false }
```

- `source` is `draft` (default) or the id of a built version of this site; a version copies exactly the routes and settings that were signed into it.
- The target is either `target_site_id` (explicit pick) or `target_environment_id`, which selects the site with the same hostname in that environment (`UNIQUE (environment_id, hostname)`). `GET /promote/targets` lists the sites of other environments the caller can see, the same hostname first.
- `apply: false` returns the diff against the target draft: `added`, `changed` (with the changed route parts, such as `mode` or `query`), `removed`, the number of unchanged routes, the changed settings and the target `revision`. Nothing changes.
- `apply: true` with that `revision` replaces the routes and settings of the target draft with the source in one transaction; a stale revision answers `409 DRAFT_CHANGED`, an empty diff `409 PROMOTE_NO_CHANGES`. The result is a draft change only: no version is built and nothing is published. The audit log records `policy.draft_update` on the target site with `change: promote`, the source site, environment and version and the counts.
- The target must be in another environment (`409 PROMOTE_SAME_ENVIRONMENT`) of the caller's organisation and visible to the caller: a site of another organisation, or of an environment outside the scope of an environment-scoped member or key (K-084), answers `404 PROMOTE_TARGET_UNKNOWN`. A source without routes answers `409 PROMOTE_SOURCE_EMPTY`.

### Learning mode of a site

Learning mode is a setting of the site for the time before its routes are written. It does not protect unknown paths.

| Request | Learning off (default) | Learning on |
|---|---|---|
| Path or method without a route | refused, `403 ROUTE_UNKNOWN` or `METHOD_NOT_ALLOWED` | forwarded to the application; the decision is recorded with mode `observe`, action `allow`, would-action `block` and the reason it would have been refused for |
| The same, with an attack the security rules find in the path, the query or the headers | refused as unknown | forwarded; the record carries the finding of the security rules instead of `ROUTE_UNKNOWN` |
| Malformed path (`PATH_MALFORMED`) | refused, `400` | refused, `400` |
| Request to a route that exists | mode of the route | mode of the route; an enforced route still refuses |

- Without a route there is nothing that describes the body, so the body of such a request is not read or inspected, uploads are not processed and the response is not inspected. Only the request line, the query and the headers are checked.
- A restriction set by hand (address or session) is applied to these requests as well. They do not feed the automatic counters, as refused unknown paths do not today, and they are not sent to the decision model.
- The requests are counted as observed, appear among the events and feed the route suggestions below, so the routes of the site can be written from what was seen.
- The setting lives in the draft (`learning` in `GET …/policy/draft`) and is changed with `PATCH …/policy/draft/learning` and the body `{"revision": n, "learning": true}`. The call needs the permission `policy.publish` (owner, admin, publisher), writes the audit entry `policy.learning_update` and takes effect like every other draft change: when a version is built, tested and rolled out. It can be switched at any time and never changes a route.
- The signed bundle carries it as `site.learning`. The field is written only when it is `true`, so a bundle of a site without learning has the shape it always had. An agent older than this version refuses a bundle that carries the field and keeps its last policy; update the agents before switching learning on.
- A site in learning mode may publish a version without any route and without test records; without learning both are still required (`DRAFT_EMPTY`, `NO_TESTS`). Switching learning off therefore needs at least one route and one test record before the change can be published.
- Until the first version is published the agents answer `503`; learning starts with the first rollout.

### Route suggestions from traffic without a route

A request that matches no route is refused (`ROUTE_UNKNOWN`) as before. When the agent is linked to the control plane it also offers the request to a bounded in-memory queue (`AGENT_UNSEEN_QUEUE`, default 1024): the offer copies four string headers into a channel slot, never blocks and counts a drop when the queue is full (`waf_unseen_dropped_total`). Matched requests are not touched. A background goroutine turns queued requests into shapes and the agent sends them every `AGENT_UNSEEN_INTERVAL` (default `60s`) to `POST /agent/v1/policy/unseen`, split into calls below the 64 KiB body limit.

What a shape keeps:

- Method and a path template. Path segments that are all digits become `{int}`, UUIDs `{uuid}`, e-mail addresses `{email}`; segments with a run of four or more digits, encoded characters or more than 64 characters become `{str}`. These become `{token}`: long hexadecimal strings; anything the AI masking redacts (keys, tokens, addresses, long digit runs); segments of 8 or more characters that mix letters and digits; segments of 12 or more characters that are not lowercase words joined by `-`, `_`, `.` or `~` and not a camelCase name such as `getUserProfile`; and any lowercase run of 8 or more letters that looks random (five or more consonants in a row, fewer than a quarter vowels from 12 letters on, or high character entropy from 16 letters on). Dictionary-like words and camelCase identifiers stay. A short literal value that passes these rules (for example `/users/jane`) can be kept; it only leaves the agent when the whole template was seen in at least three requests. Paths deeper than 32 segments are skipped.
- Query field names (at most 24). A name that would itself be classified as a value (digits, e-mail address, token shape, encoded characters) is dropped. Each name carries a type hint (`integer`, `number`, `boolean`, `uuid`, `email`, `token`, `word`, `text`, `empty`), the largest length as a power-of-two bucket, whether the name repeated and how many requests carried it.
- The only field values ever kept are lowercase words (`a`-`z`, `_`, `-`, at most 16 characters) of a field that is not sensitive by name, so that a small set such as `asc`/`desc` can become an allowed list. The agent counts each word per request and sends the words of a field only when every word of that field in the interval was seen in at least five requests and the field had at most eight distinct words; a field with any rarer word, any non-word value or more words looks like free text and sends none. A capitalised word (such as a name) is never a word.
- The body kind (JSON, form, multipart or other) and its size as a power-of-two bucket. Bodies of unmatched requests are not read, so body field names are unknown.
- No client address, header, cookie, session or request id.

A template stays in the agent's memory until it was seen in three requests; a template that does not reach three requests within 10 intervals is forgotten and only counted. When the table of an interval is full, a template seen once makes room for a new one; otherwise the new one is counted as overflow.

The agent and the control plane use the same classifier (`internal/unseenshape`). The control plane validates every shape again, classifies every literal path segment, field name and word once more and replaces or drops what fails, ignores shapes with fewer than three requests, drops any word of a sensitive or non-word field and of a field already marked as having many words, merges shapes per site by method and template in `waf.unseen_requests` (tenant row-level security) and keeps at most 500 templates per site. When the site is full, a new template replaces the stored one with the fewest requests only if it has more; otherwise it is counted. Queue drops, overflow and skipped requests are only counted (`waf.unseen_losses`). Shapes not seen for 7 days are not listed, are deleted on the next report of an agent of the site and by the hourly sweep of the control plane (`waf.unseen_cleanup`) even when no agent reports any more. The sweep function does nothing inside a tenant or user session and never uses a time later than the database clock. An agent can report 30 times a minute.

A suggestion is marked `wide` when a path part accepts any text (`{str}`, including templates merged from several literal values; `templates` tells how many) or its body accepts any field; the panel shows how many observed paths were merged and the operator has to confirm the wider match before the route can be added.

`GET /unseen` (`policy.read`) returns the shapes of the last 7 days, merged once more (three or more distinct literal values at the same position behind the same prefix become one `{str}` template, so scanner noise collapses), each with a suggested route built by a pure function: the path template with parameter names taken from the preceding segment (`/orders/{int}` becomes `/orders/{order_id}`, an integer with minimum 0), query fields as integer, number, boolean, string with the uuid pattern, string with the observed length bucket (at least 16) or, with at least five requests and at most eight words, an allowed list; no field is required; unknown query fields are refused; JSON and form bodies get a size limit and accept any field (`BODY_FIELDS_UNKNOWN`); multipart and other bodies are not suggested. Every suggested route starts in `observe` mode, its id derives from method and literal segments and never collides with a draft route, and `covered` tells whether the draft already matches it. The coverage report in the panel shows the list on request; the operator reviews the route, may change its id and mode and adds it to the draft with `PUT /draft/routes/{route}`. Nothing is published.

## Preview

`POST /simulate` evaluates sample requests against the draft and the published version and returns the before and after decision and whether it changed.

```json
{ "requests": [ { "name": "product name", "method": "GET", "path": "/search", "query": [ { "name": "q", "value": "C++ book" } ] } ] }
```

The "Try a request" tab of the endpoints screen uses this endpoint for one request at a time: method, path, query parameters, headers and a JSON or form body (`body` is a JSON object; with `content_type: application/x-www-form-urlencoded` it is sent to the engine as form fields). It shows the decision of the draft and of the published version side by side: allowed, blocked or observed (allowed, would be blocked), status, reason code, field, rule and route. The engine runs inside the control plane on the compiled policy; nothing is sent to the origin or any other address, and the request is not stored, logged or written to the audit log.

`GET /simulate/samples?limit=20` (permission `audit.read`, at most 50) offers the most recent field samples of the site as ready-made requests. Samples are masked at the agent before they are stored (`redactions` counts masked parts); only samples that can be rebuilt as a whole request are listed (one field, no files, no multipart body, no nested body field).

The preview has no side effects: no request goes to the origin, agent counters do not change, no audit record is written and the draft does not change. The response does not echo the request values back.

Positive and negative samples saved with `PUT /tests/{name}` are used to test the version.

## Publishing pipeline

```mermaid
stateDiagram-v2
  [*] --> built: POST /versions
  built --> tested: test
  tested --> observing: observe
  observing --> tested: cancel
  tested --> approved: approve
  observing --> approved: approve
  approved --> canary: rollout canary
  canary --> active: rollout full
  canary --> failed: cancel
  approved --> active: rollout full
  active --> superseded: new release or rollback
```

| Step | Request | What happens |
|---|---|---|
| Build | `POST /versions` | The draft is compiled, receives a site-specific increasing sequence number (`rev-7`) and is signed. |
| Test | `POST /versions/{version}/test` | The saved samples are run. If even one fails, the version does not advance. |
| Observation | `POST /versions/{version}/observe` | The version is loaded on the agents as a shadow. The published version keeps making decisions; the shadow decision is written only to the record and the metric and produces no enforcement. |
| Approval | `POST /versions/{version}/approve` | In a production environment an authorised second person, different from the one who built the version, approves it. |
| Gradual rollout | `POST /versions/{version}/rollout` | The `canary` step first gives the version to a limited number of agents. The `full` step is accepted only after the canary agents have reported that they applied the version without error. |
| Cancel | `POST /versions/{version}/cancel` | Stops the canary or observation step without publishing. |
| Rollback | `POST /rollback` | Produces a new release, with a new sequence number, from the rules of the previous version. A reason is required and is written to the audit log. |

In test environments approval is optional. In a production environment publishing without approval receives `409 APPROVAL_REQUIRED`, and approving one's own version receives `403 SECOND_APPROVER_REQUIRED`.

`GET /rollout` shows the published, canary and observed versions and the version and error reported by every agent.

## Agent side

The agent regularly reports to the control service which version it is running and receives the bundle assigned to it. Before the bundle is applied the following are verified in order.

1. Envelope format and Ed25519 signature.
2. Scope: the organisation, environment and site ID must be the same as the agent's enrolled identity.
3. Sequence number: a bundle older than the applied version is not accepted.
4. Compilation: the bundle must compile on the agent.

If all pass, the new version takes effect with a single atomic pointer swap. Every request is evaluated to the end with the version that was current when it started; the decision of one request cannot mix the rules of two versions. The verified bundle is written to the agent's state directory, and on restart it is loaded from there independently of the network.

If verification fails the running version does not change and the agent reports the reason.

| Code | Meaning |
|---|---|
| `SIGNATURE_INVALID` | The signature or the key does not match. |
| `ENVELOPE_INVALID` | The envelope could not be read. |
| `BUNDLE_INVALID` | The content does not conform to the contract. |
| `SCOPE_MISMATCH` | The bundle was produced for another site. |
| `SERIAL_STALE`, `SERIAL_REUSED`, `SERIAL_INVALID` | The sequence number goes backwards, collides with another version or is missing. |
| `COMPILE_FAILED` | The bundle could not be compiled on the agent. |

While a canary agent is reporting an error, the `full` step is rejected with `409 CANARY_NOT_CONFIRMED`.

The agent's local state is read from the management endpoint: `GET /internal/v1/policy`.

### Managed mode

With `AGENT_BOOTSTRAP=off` the agent starts without a bootstrap bundle and receives its policy only from the control service. In this mode the origin address is given locally (`AGENT_ORIGIN_URL`, `AGENT_ORIGIN_SERVER_NAME`); a bundle cannot change the origin. Until the first verified bundle arrives the agent passes no traffic and returns `503`.

## Rate limit

A route may carry a `rate_limit` with `requests`, `window_seconds` and `key` (`address` or `session`). When the sender exceeds the limit the agent answers 429 with a `Retry-After` header. In observe mode the action stays `allow` and `would_action` carries `rate_limit`. The full field reference is in `docs/policy-language.md`.

The counter is shared across agents through the state store (Valkey). When the store is unreachable each agent falls back to a bounded in-memory counter; the agent may admit slightly more requests than the configured limit while degraded, but memory stays bounded and enforcement never stops entirely. See `docs/policy-language.md` for the degraded behaviour, the key semantics and the validation bounds.

Rate-limit refusals are counted in usage alongside policy refusals in the minute totals (the wire uses the `blocked_policy` column to avoid a migration). The events list and the breakdown by reason show them separately under origin `quota` with action `rate_limit`. A rate-limit refusal never feeds the enforcement counters and never creates a restriction or an incident.

## Limits

- During observation, if the candidate version requires a body that the published version does not read, no shadow decision is produced and it is counted as `SHADOW_BODY_UNAVAILABLE`.
- The aggregate comparison report of shadow decisions and the number of affected sessions arrive in the panel in stage 12 together with the event stream. In this stage they are visible in the agent records and in the `waf_shadow_decisions_total` metric.
- The preview (`POST /simulate`) cannot send a multipart body, so an upload route is verified on a running agent, not in the preview.
