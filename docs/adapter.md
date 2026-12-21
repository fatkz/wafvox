# Server adapter

The adapter sits in front of a server that does not run the decision engine in its own process. For every request it asks the agent's decision service, applies the returned action and reports what it applied. The `internal/adapter` package is a Go HTTP middleware, and `cmd/adapter` runs it as a reverse proxy. Adapters in other languages implement the same contract (`api/decision-v1.yaml`).

```
Client → adapter (TLS) → application
              │
              └→ agent decision service (mutual TLS, 8445)
```

## Running

| Environment variable | Default | Meaning |
|---|---|---|
| `ADAPTER_LISTEN` | `:8443` | Client listener |
| `ADAPTER_DECISION_URLS` | required | Comma-separated decision service addresses. Tried in order |
| `ADAPTER_DECISION_SERVER_NAME` | `agent` | Name expected in the decision service certificate |
| `ADAPTER_ORIGIN_URL` | required | Application address |
| `ADAPTER_ROUTES` | `[]` | Route rules, JSON array |
| `ADAPTER_METRICS_LISTEN` | `127.0.0.1:9100` | `waf_adapter_*` counters |

In the example stack the adapter is at `https://localhost:9446`.

## Request flow

1. The adapter generates a request ID and writes `X-Request-Id` to every response.
2. It parses the path and the query once. Broken encoding, an empty name, more than 64 pairs or a value over the limit receives a local 400 and the decision service is not asked.
3. It determines the coverage (`coverage`) of the body.

   | Case | `coverage` |
   |---|---|
   | No body | `no_body` |
   | A single JSON object within 48 KiB with no duplicate keys | `complete_json`, the body is sent byte for byte |
   | Form, file, large body, malformed JSON, root array, compressed body | `incomplete` |

4. It calls `POST /v1/decide`. The timeout is 300 ms per attempt. On a connection error, a timeout, a 5xx or a 429 it moves to the next address with the same `request_id` and the same bytes. A 409 is not retried.
5. It applies the decision: `allow` forwards the request to the application once, `block` and `rate_limit` never reach the application.
6. It reports the applied action with `POST /v1/outcomes`. The report is sent in the background from a bounded queue and does not hold up the request path.

The adapter never sends the request to the application a second time under any circumstances. Write requests are not retried automatically.

## Failure policy

When no decision can be obtained (timeout, connection error, invalid response) the route rule applies. The rule is selected by an exact match on method and path.

```json
[{ "method": "GET", "path": "/search", "on_failure": "minimal", "check_response": true }]
```

| `on_failure` | Behaviour |
|---|---|
| `closed` (default) | 503 and `Retry-After`. No request goes to the application. For sensitive operations |
| `minimal` | If the minimal local protection passes, the request is forwarded and `X-Waf-Degraded: 1` is written to the response. For routes such as public search |

Minimal local protection: no body, a raw query of at most 512 bytes, at most 16 pairs, and no control character or `<`, `>`, `"`, `'`, `;`, backtick or backslash in any name or value. If the condition is not met the request receives 400.

A failure is not counted as a user violation; no outcome report is sent in this case.

## Response check

On a route with `check_response: true` the adapter holds the application's response before sending it. If the response is 2xx, `application/json`, uncompressed and at most 60 KiB, `POST /v1/check-response` is called.

| Result | Behaviour |
|---|---|
| `forward` | The response is sent unchanged with its status, headers and body |
| `hold` | The body is discarded and the client receives 502 `response_withheld` |
| Check call failed | Held on a `closed` route, sent on a `minimal` route |
| Uncheckable response (another type, large, streaming) | Sent unchanged and the `response_unchecked` counter increases |

## Difference from the in-process engine

The decision comes from the same engine, but the adapter sends only the input the contract can carry.

| Topic | Agent directly at ingress | Adapter |
|---|---|---|
| Form body | Inspected field by field | `incomplete`, 400 on a route with a body definition |
| Malformed JSON, duplicate key | `BODY_MALFORMED`, 400 | `BODY_INCOMPLETE`, 400 |
| Request headers | CRS header rules run | Headers are not sent |
| Decision time | In-process call | A network call and a state store write are added |

For the inputs the contract carries (path, query, small JSON body) both paths choose the same action. This equality is tested with twenty-five samples by `TestAdapterAndInProcessEngineChooseTheSameAction`.
