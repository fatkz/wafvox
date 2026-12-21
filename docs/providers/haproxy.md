# HAProxy Runtime API (`haproxy`)

Status: local contract passed

This connector has not been tested against a live HAProxy node. Every behaviour below was proven only against the local contract server `internal/waf/providers/haproxy/haproxyfake` (unix and TCP stream socket).

An unlicensed product cannot be considered live-tested: the commands used by the connector exist in the community edition as well, but for an installation that will run on HAProxy Enterprise or ALOHA, a trial made on a node without a valid licence does not substitute for a live test and does not change the status line in this document.

## Product, version and customer prerequisite

- Product: runtime ACL entries through the HAProxy Runtime API (stats socket). The community edition, HAProxy Enterprise and ALOHA offer the same commands.
- Version: the comparison was made with the 3.2 management guide; `show acl`, `add acl`, `del acl` are defined there. The guides of older versions were not checked. The `curr_ver`, `next_ver`, `entry_cnt` fields in the `show acl` listing arrive with 2.4; the connector does not rely on these fields.
- The connector does not create or modify rules. The customer prepares the following in advance:
  1. A stats socket on every node, for example `stats socket /run/haproxy/admin.sock mode 600 level admin`.
  2. On the frontend named by `frontend_id`, a file-based source address ACL dedicated to this connection and a deny rule that uses this ACL together with the hostname, method and path conditions, for example:

     ```haproxy
     frontend fe_main
         acl wafvox_block src -f /etc/haproxy/wafvox-block.acl
         http-request deny deny_status 403 if { hdr(host) -i shop.example.com } METH_GET { path /search } wafvox_block
     ```

  3. In the vault, the ACL's name as it appears in parentheses in the `show acl` listing (`/etc/haproxy/wafvox-block.acl` in the example above; `virt@name` for a virtual list).
- Runtime entries exist only in memory: they are lost when the node restarts or the configuration is reloaded (`RUNTIME_MEMORY_ONLY`). The connector does not write to the file.
- The ACL ID (`#<id>`) is assigned in configuration order and may change on reload. The customer can pin the ID with `acl ... -u <id>`; the connector works safely with an unpinned ID as well (see below).

## Settings

| Key | Format | Meaning |
| --- | --- | --- |
| `node_pool` | `[A-Za-z0-9][A-Za-z0-9._-]{0,63}` | Name of the node pool. Queue lane `haproxy:<node_pool>`. The socket addresses are not in this setting but in the worker's local configuration. |
| `socket_ref` | `agent://secret/<name>` | Socket access entry. It is resolved on every operation and its content is never sent to the socket (see below). |
| `acl_ref` | `agent://secret/<name>` | ACL name in the vault. Format `(virt@)?[A-Za-z0-9/_.-]{1,255}`; leading and trailing whitespace is trimmed. |
| `frontend_id` | `[A-Za-z0-9_.:-]{1,128}` | The frontend holding the deny rule. Used only in reports; not sent to the socket. |

- The key set is exact: a missing or extra key prevents the connection from opening.
- Node addresses are a comma-separated list in `Deps.Endpoint`: `unix:/run/haproxy/admin.sock,tcp:127.0.0.1:9999`. At most 16 nodes. A `unix:` path must be absolute and without spaces; a `tcp:` address must be `host:port`. A list carrying a space, line break or semicolon is rejected.
- If `Deps.Endpoint` is empty the connection is created and `Preview` works with a placeholder; every operation that needs a socket returns `rejected` / `ENDPOINT_NOT_CONFIGURED`.
- `cfg.Mode` is not checked in the connector; the mode gate is in the job layer.

### Why `socket_ref` is not sent

The official Runtime API documentation has no password or login command; access is limited by socket file permissions and the `level` setting. For that reason the content of `socket_ref` is not written to the wire (`SOCKET_NOT_AUTHENTICATED`). The entry is still resolved on every operation: removing it from the vault stops the connector with `auth` / `SECRET_UNAVAILABLE` without it ever connecting to the socket.

## Minimum permission

- `show acl`, `add acl`, `del acl`. According to the configuration guide the `user` level permits no change; `admin` permits everything.
- `Test` is read-only and asks `show cli level` on every node. If all nodes are `admin` all three permissions count as granted. If a node is `user`, `runtime:add acl` and `runtime:del acl` are reported missing. At the `operator` level write permission counts as neither granted nor missing (see "What could not be verified" below).
- The socket must be open only to the agent user (`mode 600` or a dedicated group). A TCP socket does not authenticate; it must be used only on loopback or on a dedicated management network.

## Protocol

- Stream socket (unix or TCP), non-interactive mode: a single line is sent per connection, commands are separated by `;` and the line ends with `\n`. The output of every command ends with an empty line; the connector closes the connection once the expected number of blocks has arrived.
- The per-connection deadline is 10 s and the response read limit is 1 MiB.
- Commands are produced not from free text but only from the following patterns, and are checked again against the same pattern before being sent:

  ```txt
  show acl
  show cli level
  show acl #<0-999999>
  add acl #<0-999999> <address>
  del acl #<0-999999> <address>
  ```

  `<address>` is only the canonical notation of a single IPv4 or IPv6 address without a zone (carrying no `%zone`). A line has at most four commands. `clear acl`, `prepare`/`commit`, payload (`<<`) and escape (`\`) are never produced.
- The ACL name in the vault is not sent to the socket; it is only compared with the `(<name>)` field in the `show acl` listing. The name must occur exactly once in the listing (`ACL_NOT_FOUND`, `ACL_AMBIGUOUS`).

| Operation | Lines (for every node) |
| --- | --- |
| Finding the ID | `show acl` (only while the ID is not in memory) |
| Read | `show acl;show acl #<id>` |
| `Add` | Read → if the address is absent `show acl;add acl #<id> <address>;show acl #<id>` |
| `Status` | Read |
| `Remove` | Read → `show acl;del acl #<id> <address>;show acl #<id>` |
| `Members` | Read |
| `Test` | Read → `show cli level` |

### ID protection

The ID is kept in memory per node, but no command is sent trusting it: every line starts with `show acl`, and the listing on the same connection (in the same process) shows that the ID still belongs to the name in the vault.

- If a mismatch is seen on a read the ID is refreshed from the same listing and the read is repeated once.
- If a mismatch is seen on a write the command has been applied to another list. For `add`, if the address appears exactly once in that list a `del` is sent with the same ID; if a `del` succeeded an `add` is sent with the same ID. The rollback line also starts with the listing; if the listing has changed the result is `unknown` / `ACL_ID_CHANGED`. The operation is then repeated once with the correct ID.
- If the address appears more than once in the other list no rollback is made: deleting by key would also take the customer entry.

### Error mapping

| Observation | Result |
| --- | --- |
| Connection could not be established | `temporary` / `CONNECT_FAILED` |
| The `add`/`del` line was sent, the response did not complete and the re-read also failed | `unknown` / `RESPONSE_LOST` |
| The response to a read line did not complete | `temporary` / `READ_INTERRUPTED` |
| `Permission denied` in the output | `auth` / `PERMISSION_DENIED` |
| ACL name absent from the listing / more than one | `rejected` / `ACL_NOT_FOUND`, `ACL_AMBIGUOUS` |
| The ACL contains an entry that cannot be read as an address | `rejected` / `ACL_ENTRY_UNREADABLE` |
| `add`/`del` returned another error text | `rejected` / `COMMAND_REJECTED` |
| The ID did not hold on either attempt | `temporary` / `ACL_ID_CHANGED` |
| Response over 1 MiB | `rejected` / `RESPONSE_TOO_LARGE` |

Errors do not carry the socket output.

## Quota and rate limit

- The Runtime API has no rate limit or entry quota; the limit is process memory.
- Line length is limited by `tune.bufsize`; the connector's longest line is below 100 bytes.
- Every operation opens one or two short connections per node.

## Concurrency model and nodes

- There is no lock or version token. `add acl` does not check for an existing entry; the connector therefore reads first and does not write if the address exists. The caller must queue the writes on the `haproxy:<node_pool>` lane.
- Every node is read separately and written separately. `Add` returns `present` + `membership_checked` only if the entry exists on all nodes; if it exists on some it returns `pending` + `accepted` + `Operation: NODE_MISMATCH`, having written the nodes it could write.
- `Status` returns `absent` if the entry is missing on any reachable node; if the entry remains on other nodes `Operation: NODE_MISMATCH` is added. The caller re-adds with `Add` during reconciliation; `Add` writes only to the missing nodes.
- An unreachable node does not count as absence: if no other node has lost the entry `Status` returns the node's error.
- `Remove` deletes on all nodes it can reach; if a node cannot be read or deleted from, it returns that node's error.
- Membership after a removal and after an add is verified from the `show acl #<id>` output on the same connection as the command.
- After a command whose response was lost the node is read again immediately; if the expected state is visible the operation counts as a success.

## Ownership evidence

- ACL entries have no description or metadata (`OWNERSHIP_BY_CLAIM`).
- An entry is ours only if these three hold together: `member.Claimed` is true, `member.RemoteRef` is empty or is the canonical prefix of the address (`192.0.2.25/32`), and the address occurs exactly once on that node.
- While `member.Claimed` is false an existing entry is foreign for `Add` (`present` / `foreign`, nothing is written to any node), and on read its owner is `unknown`.
- A customer range covering the address (`192.0.2.0/24`, `192.0.2.0/255.255.255.0`, an IPv6 prefix) is always foreign.
- If the same address occurs more than once on a node no deletion is made on that node: `del acl` deletes all entries matching the key and would also take the customer entry. The result is `present` / `foreign`.
- `Members` lists, node by node, all single-address entries with owner `unknown`; the `RemoteRef` format is `n<node index>:<prefix>` (example `n0:192.0.2.25/32`). Customer ranges are not listed.
- Consequence: if `Add` returned an error although the command was applied on the node (`unknown` / `RESPONSE_LOST`) and the caller does not set the `Claimed` field to true on the retry, the entry counts as a customer entry and is not deleted by this product. The job layer must send the retry after an `unknown` result as claimed.
- If the customer writes the same address to the file and reloads, the entry cannot be distinguished from ours for a claimed membership.

## Not supported and limits

- There is no scope evidence: the deny rule on the `frontend_id` frontend cannot be read through the Runtime API. `Test` always returns `ScopeOK: false` and `SCOPE_NOT_VERIFIABLE`; it proves only that the ACL is unique and readable on every node.
- There is no provider-side expiry; the entry is deleted when the local duration expires.
- Ranges are not added; only a single IPv4 and a single IPv6 address. An IPv4-mapped IPv6 address is written as IPv4.
- An ACL carrying an entry that cannot be read as an address (example: a domain name) cannot be used.
- File-less (inline) ACLs cannot be found by name; the ACL must be defined with `-f <file>` or `virt@`.
- There is no persistence: putting entries back after a restart is the job of reconciliation.
- The master CLI, interactive mode and `prompt` are not used.

## What could not be verified

- No behaviour was tried on a real HAProxy.
- The minimum socket level required for `add acl` and `del acl` is not stated explicitly in the documentation. The configuration guide says "only non-sensitive changes" for `operator`; whether ACL writes fall under that could not be verified. For that reason the recommendation is `level admin`, and the reporting is cautious as described above.
- That the output of a successful `add acl`/`del acl` is empty, the exact wording of error texts (other than `Permission denied`) and the `Key not found.` response for a missing key are not in the documentation. The connector treats every non-empty output as a rejection; the only exception is the `Key not found.` text for `del`, and even then the result is read from the listing on the same connection.
- For a file-based ACL, the description text on the `show acl` line is shown in the documentation example only for an inline ACL. The connector relies only on the `<id> (<name>) ...` skeleton.
- The `0x<hexadecimal> <pattern>` format of `show acl #<id>` lines was taken from the documentation example; any other format results in `MALFORMED_RESPONSE` or a rejection and does not count as absence.
- In old multi-process (nbproc) installations it is undefined which process answers; this is not supported.
- The customer configuration above was compiled from documented directives; it was not parsed with a real HAProxy.

## Sources

Audit date: 2026-12-18.

- https://www.haproxy.com/documentation/haproxy-runtime-api/reference/add-acl/
- https://www.haproxy.com/documentation/haproxy-runtime-api/reference/del-acl/
- https://www.haproxy.com/documentation/haproxy-runtime-api/reference/show-acl/
- https://www.haproxy.com/documentation/haproxy-runtime-api/reference/show-cli-level/
- https://www.haproxy.com/documentation/haproxy-runtime-api/reference/prompt/
- https://docs.haproxy.org/3.2/management.html (section 9.3: non-interactive mode, `;` separator, empty line delimiter, `add acl`, `del acl`, `show acl`, `Permission denied`)
- https://docs.haproxy.org/3.2/configuration.html (`level`, the ACL `-u` flag, section 2.7 list names and `virt@`)
- the `haproxy` profile in `connectors/providers.json`
