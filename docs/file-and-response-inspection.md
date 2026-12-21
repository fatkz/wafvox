# File and response inspection

This stage adds two checks to the inline agent. Response inspection compares the JSON answer of the origin with the field list of the route before the first byte is sent to the client, and withholds an answer that carries an undeclared field. File inspection accepts image uploads on a multipart route, decodes and re-encodes every file in a separate process, and forwards only the re-encoded bytes to the origin. Large uploads can be held and processed in the background.

Both checks are part of the endpoint policy. The field reference is in [policy-language.md](policy-language.md), the publishing pipeline in [policy.md](policy.md).

## Response inspection

### Policy

A route may carry a `response` block. The example is the `account-v1` route of the demo policy.

```json
{
  "id": "account-v1",
  "method": "GET",
  "path": "/account",
  "mode": "enforce",
  "additional_query": "reject",
  "query": [],
  "response": {
    "fields": ["id", "name", "locale"],
    "statuses": [200],
    "max_bytes": 4096,
    "unchecked": "hold"
  }
}
```

| Field | Meaning | Default and bounds |
|---|---|---|
| `fields` | JSON paths that may appear in the answer, for example `id` or `items[].id` | Required, 1 to 256 entries, each at most 200 characters, no duplicates |
| `statuses` | Status codes the route is expected to answer with | Optional, at most 32 codes between 100 and 599, no duplicates. Without the list only 2xx answers are inspected |
| `media_types` | Media types that are inspected | Optional, at most 8, each `application/json` or an `application/…+json` type. Without the list every such type is accepted |
| `max_bytes` | Inspection limit in bytes | Default 65536 (64 KiB), ceiling 1048576 (1 MiB) |
| `unchecked` | What happens to an answer that cannot be inspected: `forward` or `hold` | Default `forward` |
| `canary_digests` | `sha256:` digests of canary tokens; an answer that contains one of the tokens is held (see [Leaks](#leaks)) | Optional, at most 16, each `sha256:` and 64 lowercase hex characters, no duplicates |
| `secrets` | `true` holds an answer that contains a private key or a common API key shape | Default off |

### Flow

The agent decides with the policy snapshot that decided the request; a policy change in the middle of an exchange does not affect the answer.

1. A route without a `response` block is not touched and the decision record carries no response fields.
2. An answer to `HEAD`, and an answer with a 1xx, `204` or `304` status, is never inspected.
3. With a `statuses` list, a status that is not on the list cannot be inspected (`RESPONSE_STATUS_UNEXPECTED`). Without the list, a status outside 2xx passes untouched.
4. A media type that is not accepted cannot be inspected (`RESPONSE_MEDIA_UNEXPECTED`).
5. A `Content-Encoding` other than `identity` cannot be inspected (`RESPONSE_ENCODED`). The agent does not decode compressed answers.
6. A declared length over the limit, or a stream that passes the limit while it is read, cannot be inspected (`RESPONSE_TOO_LARGE`).
7. Otherwise the whole body is buffered before the first byte is sent to the client. It must be a JSON object (`RESPONSE_MALFORMED` if it is not). With `canary_digests` or `secrets`, no string value or key may carry a leak (`RESPONSE_LEAK` with the path of the field). Every field must be on the `fields` list (`RESPONSE_FIELD_UNEXPECTED` with the path of the first undeclared field).

An answer that passes step 7 is forwarded with its body bytes unchanged. Because the body was buffered it is sent with a `Content-Length`.

An answer that fails step 7 is withheld on a route in `enforce` mode.

An answer that could not be inspected (steps 3 to 6) follows `unchecked`. With `forward` it is passed on and counted as `uninspected`; a stream is forwarded as a stream and the prefix that was already read is replayed first. With `hold` it is withheld.

A route in `observe` mode never withholds. The answer is forwarded and the record carries `response_would: hold`.

### Withheld answer

The client receives `502` and a body produced by the agent. No header and no body byte of the origin answer is sent.

```
HTTP/1.1 502 Bad Gateway
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
X-Content-Type-Options: nosniff

{"error":"response_withheld","request_id":"req_01JF…"}
```

A withheld answer is the origin's fault. It is not reported to enforcement and never counts against the client: the same client keeps being served on other routes. The request decision stays `allow`; only the response fields of the record show the hold.

### Reason codes

| Code | Meaning | Result |
|---|---|---|
| `RESPONSE_OK` | Every field is declared | Forwarded |
| `RESPONSE_FIELD_UNEXPECTED` | A field that is not on the list | Withheld in `enforce` mode |
| `RESPONSE_LEAK` | A string that contains a canary token or a secret shape | Withheld in `enforce` mode |
| `RESPONSE_MALFORMED` | The body is not a JSON object | Withheld in `enforce` mode |
| `RESPONSE_TOO_LARGE` | Declared length over the limit, or a stream that passes the limit | Follows `unchecked` |
| `RESPONSE_MEDIA_UNEXPECTED` | Media type that is not accepted | Follows `unchecked` |
| `RESPONSE_STATUS_UNEXPECTED` | Status that is not on the `statuses` list | Follows `unchecked` |
| `RESPONSE_ENCODED` | `Content-Encoding` other than `identity` | Follows `unchecked` |

### Record, metric and log

| Record field | Values |
|---|---|
| `response_action` | `forward` or `hold`: what was done |
| `response_would` | `forward` or `hold`: what the policy asked for. Differs from the action only in `observe` mode |
| `response_reason` | One of the codes above |
| `response_field` | Path of the undeclared field, for `RESPONSE_FIELD_UNEXPECTED` |

The counter is `waf_response_checks_total{result,reason}` with the results `forward`, `hold`, `would_hold` and `uninspected`.

The agent writes one log line per withheld answer. The line carries the route, the reason, the field path and the request id, never the content.

```
response withheld: route account-v1, reason RESPONSE_FIELD_UNEXPECTED, field "internal_note", request req_01JF…
```

### Leaks

A route whose answer is produced with the help of an AI model can hold answers that leak what the model was told.

- Canary tokens. A canary token is `wvxc-` followed by 32 characters of `a` to `z` and `2` to `7` (160 random bits). The customer puts the token into the system prompt of its model and stores only `sha256:` plus the hex SHA-256 digest of the lower-case token in `canary_digests`. The agent looks for `wvxc-` in every string of the answer, case-insensitively, hashes the 32 characters that follow and compares the digest. The token itself never reaches the control plane, the policy bundle or a log. The panel creates tokens in the browser (Endpoints, route, Model input, Create canary token) and shows a token once. Without the panel:

  ```
  token="wvxc-$(head -c 20 /dev/urandom | base32 | tr 'A-Z' 'a-z' | tr -d '=')"
  printf '%s' "$token" | shasum -a 256
  ```

- Secret shapes, with `secrets: true`: PEM private key headers, AWS access key IDs (`AKIA`, `ASIA`), GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab (`glpat-`), Slack (`xoxb-` and the other `xox` prefixes), Stripe live keys (`sk_live_`, `rk_live_`), Anthropic (`sk-ant-`), OpenAI style keys (`sk-` and `sk-proj-` followed by at least 32 characters), Google API keys (`AIza`) and npm tokens (`npm_`). JSON web tokens are not treated as secrets because login answers carry them.

Strings are compared after JSON decoding, so an escaped token (`\u0077vxc-…`) is found. A token that the model changes (spaces, translation, partial output) is not found. The record and the log line carry only the reason and the field path, never the matched text.

### Server adapter

`POST /v1/check-response` of the [decision API](decision-api.md) keeps working as before for applications that use the server adapter. This stage adds the inline path; the field check itself is the same code.

## Uploads

### Policy

A route accepts files with the body kind `multipart`. The example is the `images-v1` route of the demo policy.

```json
{
  "id": "images-v1",
  "method": "POST",
  "path": "/images",
  "mode": "enforce",
  "additional_query": "reject",
  "query": [],
  "body": {
    "kind": "multipart",
    "max_bytes": 6291456,
    "required": true,
    "additional": "reject",
    "fields": [
      { "name": "title", "type": "string", "required": false, "multi": false, "min_length": 1, "max_length": 80, "deny": ["html_tag", "control"] }
    ],
    "files": [
      { "name": "image", "required": true, "types": ["image/jpeg", "image/png"], "max_bytes": 5242880, "max_pixels": 16000000, "max_width": 8000, "max_height": 8000 }
    ],
    "upload": { "async_over_bytes": 1048576, "job_ttl_seconds": 120 }
  }
}
```

| Field | Meaning | Bounds |
|---|---|---|
| `body.max_bytes` | Limit of the whole multipart body | 1 to 16777216 (16 MiB) |
| `body.additional` | Must be `reject`: a multipart body cannot accept undeclared parts | |
| `body.fields` | Text parts, declared like form fields. A field cannot be multi-valued and cannot share a name with a file | At most 128 |
| `body.files` | File definitions | 1 to 8 |
| `files[].name` | Part name. A letter followed by letters, digits, `_` or `-` | 1 to 64 characters, unique |
| `files[].required` | The part must be present | |
| `files[].types` | Accepted types | `image/jpeg`, `image/png`, at least one, no duplicates |
| `files[].max_bytes` | Limit of the file content | 1 to `body.max_bytes` |
| `files[].max_pixels` | Limit of width × height | 1 to 40000000 |
| `files[].max_width`, `files[].max_height` | Limit of each side in pixels | 1 to 16384 |
| `upload.async_over_bytes` | A body of at least this size is held and processed in the background | 0 to 16777216 |
| `upload.job_ttl_seconds` | Lifetime of a held upload | 30 to 3600 |

The `upload` block is optional. Without it every upload is processed in line. `files` and `upload` are accepted only with the `multipart` kind.

### Flow

1. The entry server and the agent apply the body limit. A body over `body.max_bytes` receives `413` with `BODY_TOO_LARGE`. A request with another media type receives `415` with `CONTENT_TYPE_UNSUPPORTED`, a request with a `Content-Encoding` receives `415` with `CONTENT_ENCODING_UNSUPPORTED`.
2. The engine parses the multipart body strictly. A body outside the rules below receives `BODY_MULTIPART_INVALID` and no part of it is looked at further.
3. Text parts are checked against their definitions and scanned by the security rules, like form fields. File bytes are never scanned as text.
4. The cheap file checks run: presence, name, declared type, size.
5. If the route has an `upload` block and the body is large enough, the upload is held and the client receives `202` (see [Held uploads](#held-uploads)). Otherwise the deep check runs in line.
6. Deep check: every file is decoded and re-encoded by the image worker.
7. The agent rebuilds the multipart body from the text values and the re-encoded files and forwards it to the origin.

If any step refuses the request, nothing is forwarded to the origin.

### Multipart rules

- The boundary has 1 to 70 bytes and uses only letters, digits and `'()+_,-./:=?`.
- The body starts with the first boundary line and ends with the closing boundary, optionally followed by one line break. Text before the first boundary or after the closing boundary is not accepted.
- At most 16 parts.
- The headers of one part take at most 1024 bytes. Only `Content-Disposition`, `Content-Type` and `Content-Length` are accepted, each at most once; `Content-Disposition` is required. Any other part header makes the body invalid.
- `Content-Disposition` must be `form-data` with a `name` and an optional `filename`. Any other parameter, including `filename*`, makes the body invalid. A part with a `filename` is a file part.
- A part name has 1 to 128 bytes of valid UTF-8 without control characters or a backslash.
- A part cannot be a nested multipart. A `Content-Length` part header must equal the real length of the part.
- A text part carries no `Content-Type`, or `text/plain` with no charset or `utf-8`. Its value is at most 2048 bytes of valid UTF-8 without NUL.

### Cheap checks

These findings come from the engine before any file is decoded. All of them are validation problems with severity `LOW`; the answer carries the `code` and the `field` (`body` or `body.<file name>`).

| Code | Status | Meaning |
|---|---|---|
| `BODY_MULTIPART_INVALID` | 400 | The body breaks one of the multipart rules |
| `FILE_UNEXPECTED` | 400 | A part that is not declared, a file sent under a text field name, or text sent under a file name |
| `FILE_DUPLICATE` | 400 | A second file under the same name |
| `FILE_MISSING` | 400 | A required file is absent |
| `FILE_NAME_INVALID` | 400 | The file name is empty, longer than 255 bytes, `.` or `..`, or contains a slash, a backslash, a control character or an invisible direction-changing character |
| `FILE_TYPE_NOT_ALLOWED` | 415 | The `Content-Type` of the part is not on the `types` list |
| `FILE_EMPTY` | 400 | The file has no content |
| `FILE_TOO_LARGE` | 413 | The file is larger than `files[].max_bytes` |

```json
{"error":"payload_too_large","code":"FILE_TOO_LARGE","field":"body.image","request_id":"req_01JF…"}
```

A security finding in a text field takes precedence over these codes.

### Deep check

Every file is handed to a child process, `agent imagework`, which is the agent binary started in a second role. One child handles one file and exits.

- The child starts with an empty environment and `/` as its working directory, in its own process group.
- It sets its own limits before it reads the file: CPU seconds, address space (Linux), no core file, no file writes, no new file descriptors beyond its pipes. On Linux it also sets `no_new_privs`.
- The agent kills the process group when `AGENT_IMAGE_TIMEOUT` passes.
- The agent does not trust the answer. It checks that the returned type equals the signature of the input, that the dimensions are within the limits of the route, that the output is in the plain re-encoded form and that the digest matches.

The child compares the content with the file name extension and the declared type, reads the dimensions from the header before decoding, decodes the picture, applies the JPEG orientation and encodes the decoded pixels again. JPEG is written at quality 90.

Validation findings receive `422` with the `code` and the `field`.

| Code | Meaning |
|---|---|
| `FILE_TYPE_MISMATCH` | The content is not the type that the name and the declared type say, for example PNG content under a `.jpg` name, or plain text under an image name |
| `FILE_PIXELS_EXCEEDED` | Width, height or pixel count over the limits of the route. A header that promises a huge picture is refused before decoding |
| `FILE_DECODE_FAILED` | The picture is truncated or corrupt |
| `FILE_FORMAT_UNSUPPORTED` | A JPEG or PNG variant that is not accepted (see [Limits](#limits)) |
| `FILE_TIMEOUT` | The worker did not finish within `AGENT_IMAGE_TIMEOUT` |
| `FILE_PROCESSING_FAILED` | The worker ended without a usable answer, for example because it reached its CPU or memory limit |

The deep check also reads the type from the file name extension. A name it does not accept, such as a name without an extension, receives `FILE_NAME_INVALID`, and an extension or declared type outside the `types` list receives `FILE_TYPE_NOT_ALLOWED`; from this step both arrive with `422`.

Security findings receive `403` with the generic `forbidden` answer and no detail. The record carries the rule `upload-content-v1`, the family `file_upload` and severity `HIGH`.

| Code | Meaning |
|---|---|
| `FILE_TRAILING_DATA` | Data after the end of the image, or a file signature embedded in a metadata block |
| `FILE_CONTENT_DISGUISED` | The content is not an image and carries a script, markup, archive, PDF or executable signature |

Size and time problems are validation answers and never restrictions. A renamed image is a validation problem, not an attack. Only the two codes above are security findings.

### What the origin receives

- Only re-encoded bytes. Metadata (EXIF, comments, text chunks, colour profiles) is dropped and the JPEG orientation is baked into the pixels.
- The file name is `upload.png` or `upload.jpg`; the client's file name is not forwarded. The part `Content-Type` is the detected type.
- The multipart body is rebuilt by the agent with its own boundary: the text parts first, then the files.

### When the worker cannot run

If the image worker cannot be started, the agent answers `503` with `Retry-After` and forwards nothing. The record carries `applied: unavailable` and `upload_state: failed`, and the request is not reported to enforcement. A route with files on an agent started with `AGENT_UPLOADS=off` receives the same `503`.

```json
{"error":"unavailable","request_id":"req_01JF…"}
```

### Observe mode

A route in `observe` mode forwards the original request unchanged, including a file that would have been refused, and never holds an upload. The deep check still runs; the record carries `would_action`, the reason code and `upload_state`.

## Held uploads

### Flow

An upload is held when all of the following are true: the route is in `enforce` mode and has an `upload` block, the body has at least `async_over_bytes` bytes, the request passed the cheap checks, the requester can be identified, and the quarantine and the queue have room. Otherwise it is processed in line.

1. The agent writes the raw body to its quarantine directory and answers `202`.
2. A background worker of the same agent takes the job, evaluates the request again with the policy that is current at that moment, and runs the deep check.
3. Only after every file passed does the agent call the origin, with the re-encoded body and the headers of the original request.
4. The job record keeps the status code of the origin answer. The body of that answer is not kept.

```
HTTP/1.1 202 Accepted
Content-Type: application/json; charset=utf-8
Cache-Control: no-store
Location: /.well-known/waf/uploads/upl_5c0d…
Retry-After: 2

{"job_id":"upl_5c0d…","state":"queued","status_url":"/.well-known/waf/uploads/upl_5c0d…","request_id":"req_01JF…"}
```

The job id is `upl_` followed by 40 hexadecimal characters.

### Job status

`GET /.well-known/waf/uploads/{job_id}` on the same host. The path is answered by the agent itself and needs no route in the policy. `HEAD` is accepted; any other method receives `405`. Every answer carries `Cache-Control: no-store`, and `Retry-After: 2` while the job is `queued` or `processing`.

```json
{"job_id":"upl_5c0d…","state":"processing","expires_at":"2026-12-18T10:02:00Z"}
```

```json
{"job_id":"upl_5c0d…","state":"forwarded","origin_status":201,"expires_at":"2026-12-18T10:02:00Z"}
```

```json
{"job_id":"upl_5c0d…","state":"rejected","reason":"FILE_TRAILING_DATA","expires_at":"2026-12-18T10:02:00Z"}
```

| State | Meaning | Extra fields |
|---|---|---|
| `queued` | Waiting for a worker | |
| `processing` | A worker has taken the job | |
| `forwarded` | The origin was called | `origin_status`. If the answer of the origin was withheld by response inspection, `origin_status` is 502 and `reason` is `RESPONSE_WITHHELD` |
| `rejected` | The file or the request was refused; the origin was not called | `reason`: a file code, the reason code of the new decision, or `ROUTE_CHANGED` |
| `failed` | The job could not be completed | `reason`: `ORIGIN_UNREACHABLE`, `FILE_PROCESSING_FAILED`, `QUEUE_FULL`, `POLICY_UNAVAILABLE` or `ORIGIN_REQUEST_INVALID` |
| `expired` | The job was not finished within its lifetime | `reason`: `JOB_EXPIRED` |

`expires_at` is the time of acceptance plus `job_ttl_seconds`.

### Ownership

A job is bound to its requester: the security session when the request arrived with a valid session cookie, otherwise the verified client address. The record stores a digest of the owner. Anyone else, and any unknown id, receives the same `404`.

```json
{"error":"not_found","request_id":"req_01JF…"}
```

A client with neither a session nor a verified address cannot be given a job; its upload is processed in line.

### Storage and lifetime

- The quarantine directory is private to the agent: mode 0700, files 0600, random file names that are unrelated to the job id. The directory is emptied when the agent starts.
- The job metadata is shared through Valkey under `waf:upload:{tenant/environment}:<job_id>`, so any agent of the site can answer the status query. The file stays on the agent that received it, and only that agent processes it. Without Valkey the metadata is kept in memory.
- A job that is not finished when `job_ttl_seconds` passes becomes `expired` and its file is deleted. Processing and the origin call are cut off at the same moment.
- A finished record is kept for 10 minutes. After that the id answers `404`.
- An agent restart drops the held files. Their jobs are reported as `expired` once their lifetime passes.
- `AGENT_QUARANTINE_JOBS` and `AGENT_QUARANTINE_MB` bound the number and the total size of held uploads. When the quarantine or the queue is full, the upload is processed in line.

### Policy changes and enforcement

The request is evaluated again when the job is processed. If the policy no longer accepts the request the job is `rejected` with the new reason code. If the request is still allowed but no longer belongs to the same upload route, the reason is `ROUTE_CHANGED`.

A security finding in a held file is reported to enforcement when the job finishes, for the session and the address of the original request.

## Agent settings

| Environment variable | Default | Meaning |
|---|---|---|
| `AGENT_UPLOADS` | `on` | `off` disables file processing; a route with files then answers `503` |
| `AGENT_IMAGE_TIMEOUT` | `15s` | Time limit for one file. A duration between `100ms` and `2m` |
| `AGENT_IMAGE_MEMORY_MB` | 768 | Memory limit of the image worker, 32 to 16384 |
| `AGENT_IMAGE_CPU_SECONDS` | 10 | CPU time limit of the image worker, 1 to 600 |
| `AGENT_IMAGE_PARALLEL` | 2 | Image workers that run at the same time and background workers for held uploads, 1 to 64 |
| `AGENT_QUARANTINE_DIR` | `<AGENT_STATE_DIR>/quarantine` | Directory for held uploads. Must be an absolute path |
| `AGENT_QUARANTINE_JOBS` | 64 | Held uploads at the same time and length of the queue, 1 to 4096 |
| `AGENT_QUARANTINE_MB` | 256 | Total size of held uploads, 1 to 65536 |

An invalid value stops the agent at start. If the quarantine directory cannot be prepared the agent starts, writes one log line and processes every upload in line.

## Decision record and metrics

| Record field | Values |
|---|---|
| `upload_files` | Number of files in the request |
| `upload_state` | `clean`, `refused`, `failed` or `queued` |
| `upload_job` | Job id of a held upload |
| `applied` | `queued` with `http_status` 202 for a held upload, `unavailable` with 503 when the worker could not run |

| Metric | Meaning |
|---|---|
| `waf_upload_files_total{result}` | `clean` counts files that passed in line, `refused` requests refused by the deep check in line, `failed` requests and held jobs that could not be completed |
| `waf_upload_jobs_total{state}` | `queued`, `forwarded`, `rejected`, `expired` |
| `waf_upload_held_jobs`, `waf_upload_held_bytes` | Uploads that are held now and their total size |
| `waf_upload_held_files` | Files in the quarantine directory |
| `waf_response_checks_total{result,reason}` | Response inspection, see above |

## Entry servers

The global body limit of both entry profiles stays at 1 MiB. Only the upload path accepts a larger body, 17 MiB, which is above the 16 MiB ceiling of a multipart route. A body between the route limit and the entry limit is answered by the agent with `BODY_TOO_LARGE`; a body over the entry limit is answered by the entry with `413` and never reaches the agent.

- NGINX: `location = /images` sets `client_max_body_size 17m`. One such location is added per upload route. Details: `deploy/nginx/README.md`.
- Apache: `<Location "/images">` sets `LimitRequestBody 17825792`, and two `RewriteCond` lines check the declared length. Details: `deploy/apache/README.md`.

Neither profile intercepts an error answer of the agent (`proxy_intercept_errors` is not set in NGINX, `ProxyErrorOverride` is `Off` in Apache), so the withheld-response answer reaches the client with the status and the body the agent sent.

## Demo routes

| Route | Definition |
|---|---|
| `images-v1` | `POST /images`. One required file `image`, JPEG or PNG, 5 MiB, 16 megapixels, 8000 × 8000. Optional `title`. Body limit 6 MiB. Held from 1 MiB, job lifetime 120 s |
| `account-v1` | `GET /account`. Fields `id`, `name`, `locale`, status 200, limit 4096 bytes, `unchecked: hold` |

## Verification

`make qa-10` runs the package tests and the end-to-end tests in `tests/stage10` through both entry servers.

| Test | What it proves |
|---|---|
| `TestAccountAnswerWithOnlyDeclaredFieldsPassesUnchanged` | A conforming answer reaches the client byte for byte |
| `TestUndeclaredPrivateFieldNeverLeavesTheAgent` | An undeclared field produces `502`, no part of the answer reaches the client, the client is not penalised |
| `TestAnswersThatCannotBeInspectedAreWithheldOnAStrictRoute` | Large, streamed, HTML and error answers are withheld with `unchecked: hold` |
| `TestRoutesWithoutAStrictPolicyKeepForwardingLargeAnswers` | Routes without a response policy are not inspected |
| `TestValidPNGReachesTheOriginReEncodedWithoutItsMetadata`, `TestValidJPEGReachesTheOriginReEncodedWithoutItsMetadata` | The origin receives different bytes, the same pixels (PNG), no metadata, the name `upload.png` or `upload.jpg` |
| `TestCorruptAndMislabelledFilesAreRefusedAsValidationProblems` | Truncated, corrupt, mislabelled, oversized-header, disallowed and empty files receive a validation answer and never reach the origin |
| `TestFilesCarryingActiveContentAreRefusedAsAttacks` | Appended script, PHP or archive data and disguised scripts receive `403` |
| `TestOversizedUploadsGetASizeAnswerAndTheClientIsNotPenalised` | File, route and entry limits answer `413`; the client is not restricted afterwards |
| `TestMalformedMultipartBodiesAreRefusedBeforeAnyFileIsProcessed` | Missing closing boundary, duplicate file, wrong media type, missing file |
| `TestLargeUploadIsHeldAndForwardedOnlyAfterProcessing` | `202`, status through either entry server, `404` for another session and an unknown id, the origin is called once with re-encoded bytes, the quarantine is empty afterwards |
| `TestHeldUploadWithActiveContentIsRejectedAndNeverForwarded`, `TestHeldUploadThatCannotBeDecodedIsRejectedWithItsReason` | A refused held file ends as `rejected` with its code and the origin is not called |
| `TestProcessingTimeLimitIsAValidationAnswerAndNeverARestriction` | Repeated `FILE_TIMEOUT` answers do not restrict the client |

The host tests check the entry limits, that the shipped agent contains the image worker, and that the quarantine directory is private and empty after the tests. They also check that the agent logs do not contain the private values used by the tests.

## Limits

- Only JPEG and PNG are accepted. Animated PNG, and CMYK, 12-bit, lossless, arithmetic-coded and multi-picture (MPF, Ultra HDR) JPEG are refused with `FILE_FORMAT_UNSUPPORTED`. Other file types cannot be accepted through a multipart route yet.
- There is no antivirus scanning.
- The image worker has resource limits but no seccomp, namespace or cgroup isolation. On macOS there is no address-space limit.
- Re-encoding changes bytes: JPEG is compressed again at quality 90 and colour profiles are dropped.
- Response inspection covers JSON object bodies up to 1 MiB. Compressed answers are not decoded. A larger or streamed answer can only be forwarded or withheld as a whole.
- The origin answer to a held upload is not delivered to the client; the client learns only its status code.
- The preview in the control plane (`POST /simulate`) cannot send a multipart body.
