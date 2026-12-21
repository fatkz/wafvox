# Protocol compatibility

| Protocol | Status | Tested |
|---|---|---|
| HTTP/1.1 | Supported | Yes |
| Client-side HTTP/2 over TLS | Supported | Yes |
| WebSocket (RFC 6455) | Supported | Yes |
| Server-Sent Events (SSE) | Supported | Yes |
| gRPC | Not supported | No |
| HTTP/3 (QUIC) | Not supported | No |

The opening request of a WebSocket or SSE stream is inspected by the
security engine like any other request. Validation rules, security
rules, session checks and active restrictions all apply. When the
opening request is refused, the connection to the origin is never made.

After the stream opens, content flowing through the tunnel (WebSocket
frames, SSE events) is **not** inspected. The panel displays this limit
on every route that declares a `stream` kind.

WebSocket streams are subject to an idle timeout, a lifetime limit and a
cap on concurrent open streams, all configurable through agent
environment variables.

The entry configuration drafts carry one location per stream path (at
most 32, kind `websocket` or `sse`, match `exact` or `prefix`) with a
stream timeout of 10 to 86400 seconds, 3600 by default. A first draft
takes these paths from the routes of the published policy that declare
`stream`; a templated path becomes its literal prefix, and a route whose
path needs characters outside `A-Z a-z 0-9 / . _ ~ -` is named in the
check list instead. NGINX gets HTTP/1.1 with the `Upgrade` and
`Connection` headers for WebSocket and no buffering or cache for SSE.
Apache HTTP Server gets separate balancer pools with `upgrade=websocket`
(2.4.47 or newer) or `flushpackets=on` and the stream timeout, needing
`mod_proxy`, `mod_proxy_http`, `mod_proxy_balancer` and
`mod_lbmethod_byrequests`; all other traffic keeps the read timeout. Every
Apache draft needs `mod_ssl` built with OpenSSL 1.1.1 or later (TLS 1.3),
next to Apache 2.4.47 for WebSocket; a `mod_ssl` without TLS 1.3, such as
the one of the `httpd` shipped with macOS (LibreSSL 3.3.6), is not
supported. In
Apache an `exact` path also covers the paths below it, as `ProxyPass`
matches whole path segments.
