# Panel: sign-in, firewall connections and restrictions

This document describes the first pages of the operator panel: sign-in, **Integrations → Firewalls** and **Restrictions**. The endpoint contract is in `docs/management-api.md`; account and role rules are in `docs/accounts.md`.

## How the panel works

- The browser only ever talks to the panel's own origin. The panel server forwards `/api/...` and `/management/...` to the control plane and forwards nothing else.
- The default and fallback language is English. Turkish is selectable. A saved choice wins, otherwise English is used. Language and appearance (system, light, dark) are switched in the top right corner and stored in cookies.
- All visible text lives in `web/locales/en.json` and `web/locales/tr.json`. Code holds keys only.
- The organization is chosen in the header, the site with the **Site** picker at the top of each page. The pickers list the organization's projects, environments and sites.
- No page offers a field for a provider password, key or token. The only password fields are for the account's own password (sign-up, sign-in, re-authentication, reset and invitation). Secrets the control plane issues (webhook signing secret, join token, recovery codes) are shown once and never again.

## Routes

| Page | Path |
|---|---|
| Sign in | `/login` |
| Firewall connections | `/panel/integrations/firewalls` |
| Add connection | `/panel/integrations/firewalls/new` |
| Connection detail | `/panel/integrations/firewalls/{id}` |
| Edit connection | `/panel/integrations/firewalls/{id}/edit` |
| Restrictions | `/panel/restrictions` |
| New restriction | `/panel/restrictions/new` |
| Restriction detail | `/panel/restrictions/{id}` |

### Account pages

These pages are reachable without a session. The mails of the control plane link to them.

| Page | Path | Management routes |
|---|---|---|
| Sign up, form only with `CONTROL_SIGNUP=open` | `/signup` | `POST /api/v1/auth/signup` |
| Confirm the email address | `/verify-email?token=` | `POST /api/v1/auth/verify-email`, `POST /api/v1/auth/verify-email/resend` |
| Ask for a password reset, set a new password | `/reset-password`, `/reset-password?token=` | `POST /api/v1/auth/password/forgot`, `POST /api/v1/auth/password/reset` |
| Accept an invitation | `/accept-invitation?token=` | `GET /api/v1/invitations/lookup`, `POST /api/v1/invitations/accept` (signed in with the invited address), `POST /api/v1/invitations/register` (new account) |

A link token is accepted only in its stored shape; anything else shows the "link is incomplete" state and no request is sent.

### Workspace

Every workspace page needs a session. `{org}` is the selected organization; paths under `/api/v1/orgs/{org}` are shortened to their last part.

| Page | Path | Management routes |
|---|---|---|
| Setup | `/app/onboarding` | `projects`, `projects/{id}/environments`, `environments/{id}/sites`, `sites/{id}`, `sites/{id}/verify`, `sites/{id}/enrollment-codes`, `agents`, `sites/{id}/policy/draft`, `sites/{id}/policy/assist/text`, `sites/{id}/policy/simulate` |
| Overview | `/app/overview` | `traffic/summary`, `traffic/series`, `traffic/reasons`, `traffic/latency`, `traffic/markers`, `traffic/restrictions`, `events` |
| Endpoints | `/app/endpoints` | `sites/{id}/policy/draft` and `draft/routes/{route}`, `assist/text`, `simulate`, `tests/{name}`, `versions` and `versions/{id}/test`, `observe`, `approve`, `rollout`, `cancel`, `rollout` status, `rollback` |
| Events | `/app/events` | `events`, `events/summary`, `events/{id}/context`, `events/{id}/dispute`, `exports` |
| Sessions | `/app/sessions?session=` | `sessions/{session_ref}` |
| WAF actions | `/app/waf-actions` | `GET /management/v1/restrictions`, `POST /management/v1/restrictions/{id}/revoke`, `GET /management/v1/enforcement/status` |
| Alerts | `/app/alerts` | `alerts`, `alerts/{id}/mute`, `alerts/{id}/unmute`, `alert-rules`, `alert-rules/{id}`, `alert-webhooks`, `alert-webhooks/{id}`, `alert-webhooks/{id}/test`, `alert-webhooks/{id}/secret`, `alert-deliveries` |
| Integrations | `/app/integrations` | `agents`, `agents/{id}/revoke`, `sites/{id}/join-tokens`, `sites/{id}/join-tokens/{id}/revoke`, `GET /management/v1/connectors`, `GET /management/v1/enforcement/status` |
| AI review | `/app/ai` | `ai/settings`, `ai/status`, `ai/test`, `ai/samples`, `ai/comparison`, `ai/missed` |
| Recommendations | `/app/ai/recommendations` | `ai/recommendations`, `ai/recommendations/{id}/feedback`, `dismiss`, `approve` |
| Usage | `/app/usage` | `usage/summary`, `usage/routes`, `usage/gaps`, `usage/reconcile` |
| Team | `/app/team` | `members`, `members/{user}`, `invitations`, `invitations/{id}` |
| Settings | `/app/settings` | `members`, `usage/retention`, `alert-rules`, `support-grants`, `support-grants/{id}`, `audit` |

What the workspace shows from these routes:

- **Event context.** The event drawer reads `events/{id}/context` once. It links to the route in the policy editor, to the other events with the same reason code, to the site and agent on the integrations page, to every linked restriction with its firewall tasks, and to the session history. When the route is no longer in the running version the drawer says so and links to the versions. A section named in `withheld` shows "Your role cannot read this part" instead of an empty area. The reason link opens the events filtered by that reason code (`events?reason=CODE`); route and decision stay separate filters, and the events screen refuses a reason that is not an exact code before sending it.
- **Sessions.** The session page accepts only the stored alias (64 lowercase hexadecimal characters) and sends nothing else. An unknown alias has its own state. The control plane stores no session cookie, no per-session counter and no per-session restriction; restrictions are listed by the addresses the session used.
- **Review quality.** The AI review page shows the comparison and the possibly missed values with the note the control plane returns. A score is a model answer about one value, not a calibrated confidence. Confirmed false refusals are not stored and are not shown; the nearest stored figure is "possible false refusals".
- **Deployment markers.** The traffic chart draws the markers of `traffic/markers` and lists them below the chart. A marker is the time an operator acted, not the time an agent applied the version.
- **Join tokens.** A join token is shown once when it is created. The list shows uses, refused attempts, expiry and state. Agent rows show whether the agent enrolled with a one-time code or a join token and whether it is inactive.
- **Support access.** An owner or admin grants one staff address read access to the newest events for 1 to 72 hours and can revoke it. Granting needs a sign-in made within the last 10 minutes; when it is older the panel asks for the password again and then continues.
- **Usage.** The usage page shows ledger counts only. The product has no plans, prices, payments or usage limits, and the panel has no page for them.

### Platform operations

`/platform` is a separate area for the staff of the installation. It is never part of an organization workspace and its link appears only when the session answer carries a staff role.

| Page | Path | Management routes |
|---|---|---|
| Organizations | `/platform` | `GET /api/v1/platform/organizations` |
| Organization, customer events | `/platform/organizations/{org}` | `GET /api/v1/platform/organizations`, `GET /api/v1/platform/organizations/{org}/events` |
| Service health | `/platform/health` | `GET /api/v1/platform/health` |

- An account without a staff role sees "This area is for the staff of the installation" and no staff route is called.
- A staff account without the second sign-in step sees the setup of the second step (`POST /api/v1/auth/mfa/enroll`, `POST /api/v1/auth/mfa/activate`) and nothing else. Recovery codes are shown once.
- `REAUTH_REQUIRED` opens the "Confirm your identity again" state; after the password and the code the page loads.
- Customer events are shown only under a support grant: the newest 200 events, read-only, with masked client addresses. The page shows the grant id, the reason the customer gave, when the grant was given, when it ends and how much time was left when the page was read. Without a grant the page shows the refusal and how the customer grants access.
- Service health lists installation-wide counts: organizations by state, agents (not revoked, reporting, certificates expiring), database migrations, alert deliveries, usage ledger gaps and rows, the AI review queue and the control plane version. Every block carries the time it was counted; an answer may be up to 10 seconds old. It needs no support grant and reads no customer data. It is not a monitoring system: there are no alarms, no history and no per-host figures. A figure is marked "Worth a look" when fewer agents report than are not revoked, a certificate is expiring, a delivery failed in the last hour, a usage gap is open or review is halted somewhere.
- Staff cannot read secrets and cannot change a customer's policy here: the area has no form.

## Sign-in

1. Enter email and password on `/login`.
2. If multi-factor sign-in is enabled the second step asks for the 6-digit code.
3. After sign-in the requested page opens, or the firewalls page. A `/panel/...`, `/app/...` or `/platform/...` request without a session is redirected to the sign-in page.

Error messages follow the code the API returns. The request id is shown under the message and can be attached to a support ticket.

The security token for write requests (CSRF) is issued at sign-in and kept in that tab only. A new tab opened with the same session can read pages, but a write is refused with "The security token is missing in this tab". Sign out and sign in again in that tab.

Activation, restriction approval and emergency stop need an authentication made within the last 10 minutes. When it is older the panel opens a dialog without losing the action; after the password (and the code, if enabled) the action continues. Closing the dialog applies nothing.

## Where credentials live

WAF and firewall credentials are **not** kept in the panel, the control plane or the database. The values stay in the vault of the agent inside the customer's network.

- Only the reference to the vault entry is written in the panel: `agent://secret/<name>` (lowercase letters, digits, hyphen, underscore, at most 64 characters).
- Every setting ending in `_ref` accepts only this form. Anything else is refused by the panel and by the API.
- A resource setting whose value looks like a credential (`Bearer ...`, `Basic ...`, `Token ...`, a PEM block) is refused.
- On custom connectors a setting whose name contains `token`, `secret`, `password`, `key` or `credential` and does not end in `_ref` is refused.
- The agent resolves the reference inside its own network. Request steps shown in previews arrive masked. If the panel still sees an unmasked `Authorization`, `Cookie`, `X-Api-Key` or similar header it hides the value and notes "masked by the panel".

## Firewalls

The page lists the connections of the selected site as cards: name, provider, environment, region, agent group, active and latest version, mode badge, verified permissions, last test time, quota and health. The connection name opens the detail page with settings (references and resource ids only), version history, the latest test report, **Edit**, and **Disable** for an active connection.

### Dry run is the default

Every new connection starts in `dry_run` mode. Requests are prepared and shown, nothing is written to the provider. `live` mode can only be activated when the test report proved the scope, or, for network-wide devices, after the explicit acknowledgment described below.

The catalogue status text is shown exactly as the API returns it. A provider that is not verified live carries the "Not verified live" badge and is never presented as ready.

### Steps of the wizard

| Step | What happens |
|---|---|
| 1. Provider | Pick the provider. Transport, required settings and catalogue status are shown. The provider is fixed after the first save |
| 2. Credential reference | One agent vault reference for every setting ending in `_ref` |
| 3. Resource settings | Connection name, short name, region, agent group, every resource setting of the provider, and the mode |
| 4. Scope | Environment, host (fixed to the site's hostname), method and route path |
| 5. Test | The draft is saved and a read-only test runs through the agent |
| 6. Preview and confirm | Fields that change against the active version and the effect of activation; a confirmation checkbox |
| 7. Activation | The version is sent to the agent and becomes active. Re-authentication may be asked |

Earlier steps stay reachable from the step bar. The whole wizard works with the keyboard alone: `Tab` moves, arrow keys change options, `Enter` advances.

### Test report

The test writes nothing. The report shows:

- whether the provider was reached and the identity accepted
- granted and missing permissions
- plan and quota (used / limit)
- the scope result and its issues
- capabilities: what is available, what is not, and the reasons the provider reported

A test passes only when the provider was reached, the identity was accepted and no permission is missing. A version that did not pass cannot be activated.

### Editing and versions

Every save creates a new version. The active version keeps serving until the new one is tested and activated. The save carries the last version number that was read (`If-Match`). If another session saved a version in between, the panel shows "The connection changed while you were editing"; **Load current version** refreshes the fields.

### Network-wide connections

Some devices cannot limit a restriction to one route. When the test of a `live` version cannot prove route scope on such a device, the version is marked **Network wide**:

- every restriction applied through it affects every route and host behind that device, not just the selected route
- automation never uses it
- only the organization owner can activate it

The review and activation steps show a warning block. The activation step adds an unchecked acknowledgment checkbox and the **Activate** button stays disabled until it is checked. The request then carries `acknowledge_network_wide: true`. Other roles see the warning with the checkbox and button disabled.

A route-capable provider whose rule does not match the route is different: it stops at the review step with "Scope not proven" and cannot be activated at all.

## Restrictions

### Status strip and emergency stop

The box at the top shows the enforcement status read from the agent: queue depth, oldest job age, overdue removals, paused connections and open alerts. When no agent is connected the box shows the error and the list still opens from the stored snapshot.

| Control | Effect |
|---|---|
| Halt additions | New restrictions are not sent to targets. Removals and checks continue |
| Halt everything | All external operations stop, including additions, removals and checks |
| Resume | Halted operations continue |

All three need a reason of 5 to 250 characters and re-authentication.

### New restriction

1. The form takes one IP address, the route id, method and path, a duration (1 to 60 minutes), a reason and the target connections. Ranges (CIDR), private, loopback, link-local and multicast addresses are refused. Only active connections can be targets. With no target the restriction is local only.
2. **Preview** asks the agent for a per-target preview: applicability, issues, the masked request steps, the rollback plan, the duration and a change summary. Nothing is applied.
3. **Approve and apply** starts the restriction. The approval token is single-use, kept only in the page's memory and never written to the address bar, a cookie or browser storage. Leaving the page loses it and a new preview is needed.

A preview is valid for 10 minutes and only the user who took it can approve it. If the active version of a target connection changed after the preview, approval is refused and a new preview is asked.

### Second confirmation for network-wide targets

A target that belongs to a network-wide connection carries the **Network wide** badge in the preview. The approve step then shows a second block that lists those targets, with an unchecked checkbox. **Approve and apply** stays disabled until it is checked, and the request carries `confirm_network_wide: true`. This is separate from re-authentication, and only the organization owner can give it. If the server answers `NETWORK_WIDE_CONFIRMATION_REQUIRED` the preview stays usable and the block appears.

### Detail page

The page shows the local result and one row per target: state, evidence kind, remote record id, check time, time left, attempts, error code, the overdue flag and the network-wide badge. The counters at the top give confirmed, pending, failed and overdue targets separately.

- **Partial success** is stated explicitly. One target can be confirmed while another failed or is overdue. The restriction is not enforced on a failed target.
- When no live answer comes from the agent the page shows the last stored snapshot and says so with "Showing a stale snapshot" and the time of the snapshot.
- The page refreshes every few seconds while a target is pending, less often afterwards. **Refresh** reloads by hand.

### Evidence kinds

A target's result is only as strong as what it rests on. The panel labels three different kinds of evidence differently and never substitutes one for another.

| Label | API value | Meaning |
|---|---|---|
| No evidence | `none` | Nothing has come from the provider yet |
| Submission accepted | `accepted` | The provider accepted the request. The record itself was not observed |
| List published | `feed_published` | The list was published for pull-type devices. The device fetching it was not observed |
| Membership checked | `membership_checked` | The record was read back from the provider's list. Blocked traffic was not measured |
| Enforcement measured | `enforcement_checked` | It was measured that traffic is really restricted |
| Removal checked | `removal_checked` | Reading back showed the record is gone |

"Submission accepted" does not show that a restriction works. That is known at record level with "Membership checked" and at traffic level with "Enforcement measured".

### Revoke

**Revoke** needs a reason (5 to 250 characters). A separate revoke operation starts for every target and the page keeps following until the targets finish. The restriction then reaches the "Revoked" state.

## Roles

| Action | owner | admin | developer | publisher | security_analyst | read_only |
|---|---|---|---|---|---|---|
| See connections and restrictions | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Add, edit, test and activate connections | ✓ | ✓ | ✓ | | | |
| Activate a network-wide version | ✓ | | | | | |
| Preview, approve and revoke restrictions | ✓ | ✓ | | ✓ | | |
| Approve a restriction with a network-wide target | ✓ | | | | | |
| Emergency stop and resume | ✓ | ✓ | | | | |

An action the role does not allow is refused with "Your role does not allow this action".

## Environment of the panel service

The panel is built with `web/Dockerfile` (build argument `NODE_IMAGE` is the pinned image in `deploy/versions.env`) and starts with `node server.mjs`. The process runs as a non-root user.

| Variable | Required | Meaning |
|---|---|---|
| `CONTROL_INTERNAL_URL` | yes | Internal address of the control plane, for example `https://control:8443`. Read on the server only. Without it API requests get 503 `CONTROL_UNAVAILABLE` |
| `NODE_EXTRA_CA_CERTS` | with a local CA | CA file that signed the control plane certificate. With TLS on, the health check also verifies the panel's own certificate against it |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | together | When set the panel serves HTTPS with TLS 1.3 as the minimum. Otherwise it serves plain HTTP on `PORT` and needs a TLS-terminating proxy in front |
| `PRODUCT_NAME` | no | Product name shown in the interface |
| `PORT` | no | Listening port. 8443 in the image, 3000 otherwise |

Health check: `node server.mjs healthcheck` requests the sign-in page on the loopback address and exits with 1 on anything but 200.

The control plane checks the origin of write requests, so it must accept the origin the browser uses for the panel. The session cookie has the `__Host-` prefix and `Secure`, so the browser must always reach the panel over HTTPS. The panel forwards the client address in `X-Forwarded-For`.

With a read-only root file system mount a temporary file system at `/app/.next/cache`.

## Security headers

- `Content-Security-Policy`: scripts run only with a per-request nonce, no `unsafe-inline` or `unsafe-eval`, `connect-src 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`.
- `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`.
- `Strict-Transport-Security` when TLS is on.

## Tests

```
sh scripts/tools.sh webtools sh -c "sh scripts/deps.sh && npm run -s build:standalone"
sh scripts/tools.sh browser sh -c "npx playwright test"
```

The first command prepares the production build. The second starts the panel server over HTTPS with a throwaway certificate in the same container and runs the suite against a mocked backend. The mocked suite also runs the real-stack flow (`web/e2e/flow.ts`) against the mock, so its role and label selectors stay valid.

The mocked suite also runs on a workstation without the container. It needs Node, `openssl` for the throwaway certificate, and the browser of the pinned Playwright version in the user cache:

```
cd web
npm run build:standalone
npx playwright install chromium
npx playwright test --project mocked
```

The real-stack suite `web/e2e/real/integrations.spec.ts` runs when `E2E_BASE_URL` is set. It uses the English interface and selects by role and label only.

| Variable | Required | Meaning |
|---|---|---|
| `E2E_BASE_URL` | yes | Address of the panel |
| `E2E_EMAIL`, `E2E_PASSWORD` | yes | An owner account without multi-factor sign-in |
| `E2E_SITE_ID` | yes | Id of the site to select |
| `E2E_ADDRESS` | yes | Address to restrict |
| `E2E_ROUTE_ID` | yes | Route id of the restriction |
| `E2E_CONNECTORS` | yes | JSON array `[{provider, slug, name, settings:{...}}]`. `_ref` settings are vault references. Every connector is created in `live` mode |
| `E2E_METHOD`, `E2E_PATH` | no | Scope method and path, default `POST` and `/` |
| `E2E_PARTIAL` | no | JSON `{slug}` naming the connector whose target must end as failed. Without it every target must be confirmed |
| `E2E_BEFORE_APPROVE_URL` | no | The suite sends a `POST` to this URL right before approval, ignoring TLS errors, and fails unless the answer is 2xx |
| `E2E_ENVIRONMENT` | no | Scope environment, when the site's environment name is not usable as is |
| `E2E_FORBIDDEN` | no | JSON array of raw secret values that must never appear on a page |
| `E2E_WAIT_MS` | no | How long to wait for target results, default 180000 |
| `E2E_STRICT_TLS` | no | `1` makes the browser verify the panel certificate. By default certificate errors are ignored |

The flow: sign in, add each connector through the wizard, test, see granted permissions and the scope result, activate with re-authentication, preview a restriction on all connectors, check request steps and the rollback plan of every target, call the hook, approve, wait for confirmed and failed targets with the partial-success notice, revoke with a reason and wait for the revoked state. On every screen it checks that no vault reference other than the typed ones, no account password, no value from `E2E_FORBIDDEN`, no text shaped like a credential and no unmasked sensitive header is on the page.

## Known limits

- The security token is per tab. A new tab needs a new sign-in before it can write.
- The request template of custom connectors is not edited in the panel. An existing template is kept on edit.
- Automation thresholds are neither shown nor edited in the panel.
- The route id of a restriction is typed by hand, not picked from the policy.
