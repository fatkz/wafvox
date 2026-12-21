# Accounts, organisations and permissions

The control service (`cmd/control`) holds organisations, users, teams, sites and agent identities. This document describes the account life cycle, session security, the role matrix and tenant isolation. The list of endpoints is in `docs/management-api.md`, agent enrollment in `docs/agent-enrollment.md`.

## Three access areas

| Area | Who | Identity |
|---|---|---|
| Panel and management API | Customer users | Session cookie or scoped management key |
| Agent API | Enrolled agents | Client certificate issued by the control service |
| Platform administration | Platform staff | Session, mandatory multi-factor sign-in and a time-limited support grant given by the customer |

The organisation ID is never taken from the request body or a header. In the panel the `{org}` part of the path is verified against membership; for agents it is read from the certificate.

## First administrator

The installation has no built-in administrator account or password. The first administrator is created on the setup screen of the panel (`/setup`) with a single-use code that is valid for 30 minutes.

```
sh scripts/compose.sh run --rm --no-deps control setup-link
```

The command prints a panel link of the form `<CONTROL_LINK_URL>/setup?token=…` that carries the code. It writes the link only to its own output, not to the service log. The code is stored in the database as a digest.

The setup screen asks only general information, in four steps with Back and Next: language and appearance (and the setup code when the page was opened without the link), organisation name, the administrator's name, e-mail address and password (entered twice), and a review. Sites, agents and environments are connected later from the panel. A wrong, used or expired code brings the screen back to the first step with a note that `make admin` prints a new code (`make install-admin` in an installation started with `make install`). No e-mail is sent and no verification step is needed: the account is active at once, and a successful setup opens a signed-in session. In the demo it opens the overview page; in an installation started with `make install`, where the organisation has no site, it opens "Connect a site" with the first-run steps.

While no administrator exists, the sign-in page shows only a link to the setup screen. `GET /api/v1/setup` answers `"needed": true` in that state, together with `"demo"`, which is `true` only while the control plane runs with `CONTROL_DEMO=1`. Once a user exists the command does not produce a link, `GET /api/v1/setup` answers `"needed": false`, the setup screen says that the installation is already set up, and `POST /api/v1/setup` returns 404.

## How people get an account

An installation has no public registration. Accounts come from two places: the first administrator through the setup link, and everyone else through an invitation from an owner or admin (see Invitations below).

`CONTROL_SIGNUP` keeps it that way. Its default, `closed`, leaves `POST /api/v1/auth/signup` unregistered: the path answers 404 exactly like an unknown route, and nothing is stored. `GET /api/v1/setup` reports the state as `"signup"`; while it is `false` the panel shows no sign-up link, and `/signup` says that sign-up is closed and links to sign-in. Only the demo and test Compose files set `CONTROL_SIGNUP=open`, so the suites can create organisations through the API; `make install` leaves it closed.

## Sign-up and sign-in

1. With `CONTROL_SIGNUP=open` only, `POST /api/v1/auth/signup` creates the user and their organisation in a pending state and sends a verification e-mail. If the address is already registered the response is the same; the difference is visible only in the mailbox.
2. `POST /api/v1/auth/verify-email` requires the token that arrived by e-mail and the password chosen at sign-up. The password requirement prevents someone who signs up with another person's address from getting the account activated. An unverified account is deleted after 48 hours.
3. `POST /api/v1/auth/login` verifies the e-mail and the password. An unknown address, a wrong password and an unverified account receive the same 401 response. There is a limit of 5 attempts per address and 30 per IP in 15 minutes.
4. If multi-factor sign-in is enabled the session is opened in a pending state and cannot be used on any other endpoint until `POST /api/v1/auth/mfa/verify` completes. On verification the cookie and the CSRF token are renewed.

## E-mail

Every e-mail is first stored in the mailbox table of the database (`waf.mailbox`) with a delivery state: `stored`, `queued`, `sent` or `failed`. An e-mail is sent only when an owner or admin has connected a mail server for the organisation (panel **Settings**, **Mail**; API `GET`, `PUT` and `DELETE /api/v1/orgs/{org}/mail`, permission `org.update`); otherwise it stays `stored` and `make install-mail` shows it.

- An invitation or an alert mail goes through the server of its organisation.
- An account e-mail without an organisation (password reset, verification, "an account already exists") goes through the server of the account's oldest organisation membership that has one.
- The server is chosen when the e-mail is written. An e-mail stored without a server is not sent later, so an old reset link never arrives after a server is added.

A sender in the control plane claims due e-mails with `FOR UPDATE SKIP LOCKED`, so several control plane replicas deliver each e-mail once. A failed attempt is retried after 1, 5, 15 and 60 minutes; after the fifth attempt the e-mail is `failed`. Removing the server returns its queued e-mails to `stored`. The last error is kept as a short code such as `auth_failed` or `tls_failed`; neither the password nor the body is logged.

Settings and their checks:

- Port 25, 465, 587 or 2525. Security `starttls` requires STARTTLS, `tls` is implicit TLS; certificates are verified against the system roots and the host name, with no option to skip it. `none` is accepted only when every address of the host is private.
- Loopback, link-local, multicast, unspecified and cloud metadata addresses are refused when the settings are saved and again at every connection, and the connection goes to the checked address. Private addresses are allowed for internal relays.
- The password is write-only: it is sealed with AES-256-GCM under a key derived from the installation's secret and bound to the organisation, never returned, never written to the audit log. Leaving it out keeps the stored one, an empty string removes it. Storing a password, or keeping it while host, port, security or username change, needs a re-authentication within 10 minutes (`REAUTH_REQUIRED`).
- Every header is built from fixed names; line breaks in the subject and the sender name are replaced by spaces, the sender is the configured address and the only recipient is the stored one.
- `POST /api/v1/orgs/{org}/mail/test` sends one test e-mail to the signed-in person's own address, at most 6 per minute per organisation, and answers `{"state":"sent"}` or 502 `MAIL_SEND_FAILED` with the failing step in `detail`.

Saving, removing and testing are recorded in the audit log as `mail.settings_update`, `mail.settings_delete` and `mail.test`.

## Session

| Property | Value |
|---|---|
| Cookie | `__Host-waf_admin`, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, no domain is set |
| Storage | Only the SHA-256 digest of the token on the server |
| Idle timeout | 30 minutes, extended on every request |
| Absolute lifetime | 12 hours |
| Write requests | `X-CSRF-Token` header and same origin are required, otherwise 403 `CSRF_REJECTED` |
| Sensitive operations | Re-authentication within the last 10 minutes, otherwise 403 `REAUTH_REQUIRED` |

The administrator session is completely separate from the security session issued for the customer's web traffic.

Sensitive operations: changing the password, setting up and disabling multi-factor sign-in, deleting the account, deleting the organisation, granting or removing the owner role, creating a management key, revoking an agent, giving a support grant. Re-authentication is done with `POST /api/v1/auth/reauth` using the password and, if enabled, a TOTP code.

Users list their own sessions and revoke them one by one or all at once. A password change closes the other sessions; a password reset closes all sessions.

## Multi-factor sign-in

TOTP (RFC 6238, 30 seconds, 6 digits, one step of tolerance). The secret is kept in the database encrypted with AES-GCM. A used code is not accepted a second time. On activation ten recovery codes are shown once and stored as digests; each is used once.

## Roles

| Permission | owner | admin | security_analyst | developer | publisher | read_only |
|---|---|---|---|---|---|---|
| View the organisation and members | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Change the organisation name | ✓ | ✓ | | | | |
| Delete the organisation | ✓ | | | | | |
| Invite members, change roles, remove members | ✓ | ✓ | | | | |
| Create, edit and delete custom roles (`member.roles`) | ✓ | ✓ | | | | |
| View projects, environments and sites | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Create projects, environments and sites | ✓ | ✓ | | ✓ | | |
| Verify site ownership | ✓ | ✓ | | | | |
| View agents | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Issue agent enrollment codes | ✓ | ✓ | | ✓ | | |
| Revoke agents | ✓ | ✓ | | | | |
| View events | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Export events | ✓ | ✓ | ✓ | | | |
| View the audit log | ✓ | ✓ | ✓ | | | |
| Create and revoke management keys | ✓ | ✓ | | | | |
| Write policy drafts | ✓ | ✓ | | ✓ | ✓ | |
| Publish policies | ✓ | ✓ | | | ✓ | |
| Give platform support an access grant | ✓ | ✓ | | | | |

There is no billing role and no billing permission: the product has no plans, prices or payments (K-059).

Additional rules

- Only an owner can grant, change or remove the owner role.
- Nobody can change their own role or environment (403 `SELF_ROLE_CHANGE`); another member who manages the team has to do it. An owner can still leave while another owner exists.
- An organisation always keeps at least one owner. The last owner leaving, being demoted by another owner or deleting their account receives 409 `LAST_OWNER`. The check is done with a row lock; of two concurrent requests only one passes.
- A role change takes effect on the member's open session at the next request; no new sign-in is needed.
- A person who is not a member receives 404 on the organisation path and cannot learn whether the organisation exists.
- Management keys created by a removed member are revoked.

## Custom roles

An owner or admin (any member holding `member.roles`) creates named roles from the permission catalogue in Team → Roles or with `POST /api/v1/orgs/{org}/roles`. The catalogue is grouped into the areas organisation, members, projects and sites, agents, events and audit, policies, connectors and restrictions, and management keys; `GET /api/v1/orgs/{org}/roles` returns the areas, the six built-in roles with their permissions and the custom roles with how many members and pending invitations use them.

- Built-in roles are fixed. Editing or deleting one returns 409 `ROLE_BUILT_IN`; a custom role cannot take a built-in role's name (409 `ROLE_NAME_TAKEN`, names are compared case-insensitively). Names have 1 to 60 characters, descriptions at most 200.
- Nobody can grant a permission they do not hold. Creating or editing a role with a permission the editor lacks, inviting someone with such a role, or giving it to a member returns 403 `PERMISSION_ESCALATION`. A member can also only change or remove members whose current access they fully hold.
- `org.delete` and `restriction.network_wide` can be put into a custom role only by an owner (403 `OWNER_REQUIRED`). Deleting the organisation additionally needs the owner role itself.
- Every member can read the organisation (`org.read` is always part of a custom role's effective permissions).
- A role that members or pending invitations still use cannot be deleted (409 `ROLE_IN_USE`).
- `role.create`, `role.update` and `role.delete` are written to the audit log with the name and the permission list; a member change records the old and new role, custom role and environment.
- A role edit applies to every holder from their next request, like a role change.

## Environment scope

A member or an invitation can be limited to one environment of the organisation (`environment_id`). The scoped member is treated like an environment-bound management key: every list and detail that already honours a key's environment shows only that environment's projects, environments, sites, agents, events, sessions, traffic and usage, policies, connectors and restrictions; an object of another environment answers 404. An owner can never be scoped (400 `OWNER_SCOPE_FORBIDDEN`).

A scoped member never holds the organisation-wide permissions `org.update`, `org.delete`, `member.invite`, `member.update`, `member.remove`, `member.roles`, `apikey.read`, `apikey.write`, `support.grant` and `restriction.network_wide`, whatever the role says. The audit log answers 403 `PERMISSION_DENIED`. These routes act on the whole organisation and answer 403 `ENVIRONMENT_SCOPE_DENIED` to a scoped member and to an environment-bound key:

- alert rules, alerts, mute and unmute, alert webhooks and deliveries (`/alert-rules`, `/alerts`, `/alert-webhooks`, `/alert-deliveries`);
- AI review settings, status, samples, recommendations and the review test (`/ai/settings`, `/ai/status`, `/ai/samples`, `/ai/recommendations…`, `/ai/test`); the comparison and missed-refusal views stay available and are environment-filtered;
- creating projects and environments, enrollment codes, creating and revoking join tokens and revoking agents.

## Effective permissions

`GET /api/v1/auth/session` lists, per membership, `role`, `role_name`, `custom_role_id`, `environment_id` and `permissions`, the effective permission list after the environment scope is applied; `GET /api/v1/orgs/{org}` returns the same fields for the caller. The panel shows, hides and disables controls from this list, so a custom role gates the panel exactly as it gates the API.

The permission set is loaded in the same membership query that every organisation request already runs, and the check is an in-memory set lookup; a custom role adds no database round trip. A database test counts 8 statements per authorised organisation request (session and membership transactions) for a built-in role, a custom role holding every permission and a scoped custom role alike.

Measured (micro-benchmark, `go test -bench` in `internal/control/core`, Apple M5, 10 cores, 16 GB, macOS, PostgreSQL 16 on the same host, 2026-12-19): permission check 9.7 ns/op, 0 allocs/op; effective set of a custom role holding all 30 permissions 1.75 µs/op, 8 allocs/op; a full authorised request through the gate with that role (session lookup, membership with the custom role, handler) 0.50 ms/op, 148 allocs/op. These figures are from one development machine and do not describe production capacity.

## Invitations

An invitation is bound to an e-mail address, a role (built-in name in `role`, or a custom role in `role_id`) and optionally one environment (`environment_id`), is valid for 7 days and can be revoked. The token exists only in the e-mail and is not returned in the API response. A person who has an account signs in and accepts the invitation; their e-mail must be the same as the invitation's. A person without an account sets a name and a password through the invitation link and joins the organisation directly.

## Management keys

They have the form `wafk_<prefix>_<secret>`, are shown once when created and are stored in the database as a digest. Every key is bound to one organisation, optionally to a single environment, and to the selected permissions; it is valid for at most 365 days and can be revoked. Keys can carry only read and policy draft permissions; they cannot perform membership, key or agent revocation operations and cannot be used on endpoints that require re-authentication.

## Tenant isolation

- The application connects to the database with the `waf_app` role. This role does not own the tables and cannot bypass row-level security.
- Row-level security is enabled on every table that belongs to an organisation. Rows are visible only with the organisation context set inside the transaction. The context ends with the transaction and does not remain on the pooled connection.
- Foreign keys include the organisation ID; a row of one organisation cannot be linked to a row of another organisation.
- Pre-sign-in and cross-organisation operations (session lookup, invitation acceptance, agent enrollment) are performed through narrowly scoped database functions.
- The audit log and events are append-only for the application; they cannot be updated or deleted.
- The key of the event summary cache includes the organisation and the environment restriction.

Acceptance test: two organisations use the same domain name, the same route ID, the same client address and the same user alias. The list, every filter, the summary, the cache, the CSV and the line-by-line export return only their own rows. The other organisation's object IDs receive 404.

## Platform staff

The staff role is assigned only on the server, by command.

```
sh scripts/compose.sh run --rm --no-deps control staff <e-mail> support
```

Staff cannot use the platform endpoints without multi-factor sign-in and a fresh authentication. The organisation list shows only the name, status and counts. To read the events of an organisation, an owner or administrator of that organisation must give a support grant with a reason, for at most 72 hours. Every read is written to the organisation's own audit log, the client address is masked, and session and user aliases are not shown.

## Deletion and leaving

- Deleting an account anonymises the account and removes its sessions, memberships and the keys the user created. It is refused if there is an active organisation of which the user is the only owner.
- Deleting an organisation requires an owner, re-authentication and typing the organisation's short name. All agent certificates, management keys, pending invitations and enrollment codes are revoked and export files are deleted. A deleted organisation returns 404 to its members.

## Known limits

- An unverified account holds the address for 48 hours. During this time the real owner of the address cannot sign up, and nobody can activate the account either.
- In the sign-up and password reset responses a database time difference of a few milliseconds remains between an existing and a non-existing address.
- Domain ownership is verified with a DNS TXT record or an HTTPS file. On an installation of your own the operator can instead confirm a host name on the host with `make install-confirm HOST=<host name>` (method `operator`, see [installation.md](installation.md)); this method cannot be requested over the panel or the management API. In the local demo the `local_demo` method is open only for the defined demo domain name and cannot be used in production environments.
