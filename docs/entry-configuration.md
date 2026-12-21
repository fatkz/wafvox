# Entry configuration drafts

When a site keeps its existing NGINX or Apache HTTP Server in front of the agents, the panel builds the configuration of that entry server for the customer. The draft is shown on the onboarding step of the agent, under "Entry configuration draft". The product never connects to the customer's server and never writes to it: the operator copies the draft, checks it on the server and reloads.

## What the draft is built from

A draft is rendered only from approved fields. There is no free text field and no place to add a directive; a request with any other field is refused with `JSON_INVALID`.

| Field | Rule |
| --- | --- |
| Hostname | The verified hostname of the site, read from the site record, never from the request |
| Listen address | Empty, or one IPv4 or IPv6 address |
| Listen port | 1 to 65535 |
| Agent addresses | 1 to 16 entries; each names an agent that is enrolled and active for this site and gives `host:port`, where host is a lower-case DNS name or an IP address (IPv6 in brackets) |
| Agent certificate name (NGINX only) | Lower-case DNS name expected in the agent's server certificate |
| Certificate, key, agent authority and client certificate paths | Absolute paths of at most 255 characters made of letters, digits, `.`, `_`, `-` and `/`, with no empty, `.` or `..` part |
| Body limit | 1 KiB to 1 GiB, in bytes |
| Connect timeout | 1 to 60 seconds |
| Read timeout | 1 to 3600 seconds |
| Trusted proxies | Up to 32 addresses or ranges; ranges of size zero (`0.0.0.0/0`, `::/0`) are refused |

Every value is validated, written in one canonical form and then encoded for its directive: names, addresses and numbers are written bare only if they consist of characters that cannot start a new directive or block; file paths are written in double quotes with quotes and backslashes escaped, and a path containing a control character, `$`, `%` or a backtick is refused. If any value fails, nothing is stored and the answer is `ENTRY_SETTINGS_INVALID` with the name of the field.

## Safety properties kept from the stock entries

The templates follow `deploy/nginx/conf.d/waf.conf` and `deploy/apache/httpd.conf`:

- The client cannot choose identity headers: `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are set by the entry, and `Forwarded`, `X-Real-IP` and `X-Request-Id` from the client are removed. A forwarded client address is trusted only from the listed proxy ranges.
- There is no path to the origin: the only forwarding target is the pool of agents, reached over TLS 1.3 with the agent certificate verified against the agent authority and with the entry's client certificate.
- The agent authority that `sh scripts/install.sh entry-files` exports as `agents-ca.crt` is a separate authority of the installation that signs only the certificate of the agents' listener for entry servers (names `agent` and `agent2`); its key stays in the installation secrets. NGINX verifies that certificate by authority and the name `agent`. Apache HTTP Server checks a backend certificate against the client's host name when `ProxyPreserveHost` is on, which the agents need to recognise the site, so the Apache draft sets `SSLProxyCheckPeerName Off` and `SSLProxyCheckPeerCN Off` and keeps `SSLProxyVerify require` and `SSLProxyCheckPeerExpire On`: only a certificate of that authority is accepted.
- Apache HTTP Server needs `mod_ssl` built with OpenSSL 1.1.1 or later, because every hop to the agents is TLS 1.3. A `mod_ssl` without TLS 1.3, such as the one linked to LibreSSL 3.3.6 in the `httpd` of macOS, refuses the draft at `httpd -t` with `SSLProtocol: Illegal protocol 'TLSv1.3'`. The check list of an Apache draft names this requirement.
- When no agent answers, the entry returns `503` with `{"error":"unavailable"}`, `Cache-Control: no-store` and `Retry-After`; the request is not sent anywhere else.
- Bodies over the limit are refused at the entry.

The stock entries also carry demo-specific locations (`/images` with its own body limit, `/ws/` for WebSocket and `/events` for server-sent events). These paths belong to the demo shop, not to a customer site, so a draft does not contain them: every request goes through the single catch-all location, which clears `Connection` and therefore does not open a protocol upgrade. A site that needs WebSocket or SSE through its entry adds the stream locations itself, modelled on the stock files.

## Versions, diff, checks and rollback

`POST /api/v1/orgs/{org}/sites/{site}/entry-drafts` with `{"kind": "nginx" | "apache", "settings": {...}}` needs `project.write`. A draft whose content equals the latest version of that kind is not stored again (answer `200`, `changed: false`); a different draft becomes the next version (answer `201`) and writes the audit record `entry_draft.create`. The last 50 versions of each kind are kept. At most 30 drafts per site are built in ten minutes.

`GET /api/v1/orgs/{org}/sites/{site}/entry-drafts?kind=nginx|apache` needs `project.read`; without `kind` it uses the site profile when that is `nginx` or `apache`, otherwise NGINX. Both answers carry:

- `current`: the latest version with its content, suggested file name and stored fields.
- `diff`: a unified diff from the previous version to the current one.
- `checks`: what the generator validated: fields approved, site ownership verified, listed agents enrolled, listed agents connected (heard from within 90 seconds), certificate paths set, and the syntax check (`nginx -t` or `httpd -t`) the operator must run on the server. `ready` is true when no check failed.
- `rollback`: put back the previous file (the previous version number, or the file used before the first draft), run the syntax check, then reload without dropping connections (`nginx -s reload` or `httpd -k graceful`).

Drafts belong to the organization of the site (row-level security), are invisible to other organizations, and a member scoped to one environment sees only drafts of that environment's sites. Stored versions cannot be changed.

## Applying a draft

1. Save the current configuration file of the entry.
2. Place the draft, for example as `/etc/nginx/conf.d/entry-<hostname>.conf` or in an `Include`d file for Apache.
3. Run `nginx -t` or `httpd -t`. Do not reload when it fails.
4. Reload with `nginx -s reload` or `httpd -k graceful`; open connections are kept.
5. To roll back, restore the saved file, run the check again and reload.

The test profile proves that the pinned images accept generated drafts: `tests/stage17/host/test_entry_draft.py` generates drafts through the control plane, places them under `/tmp` inside the running `nginx` and `apache` containers, runs `nginx -t -c` and `httpd -t -f` against a copy of the stock main configuration, and leaves the running configuration untouched.
