# Data model

This document describes the entities of the control plane database as defined by `migrations/0001_installation.sql` to `migrations/0016_analytics.sql`, the entities that deliberately live outside SQL, their owners and their retention. Later migrations are not covered here. Column-level detail is in the migration files; endpoint detail is in [management-api.md](management-api.md).

## Conventions

- Every table is in the schema `waf`. Every tenant table carries `org_id`, has row-level security enabled, and is visible to the application role only for the organisation set in the session of the caller ([accounts.md](accounts.md)).
- Child tables reference their parent with a composite key that includes `org_id` (for example `(org_id, site_id)`), so a row cannot point at a parent of another organisation.
- "Owner" below is the narrowest scope the row belongs to: installation, user, organisation, environment, site or agent.
- "Retention" names the rule that removes the row. "With its owner" means the row has no rule of its own and disappears through `ON DELETE CASCADE` when the owning row is removed.
- Short-lived and very high-volume objects are not written to SQL per request: security sessions, refusal counters, local restrictions and firewall tasks live in the state store, and traffic reaches SQL only as per-minute counters and as refusal records.

## Relationships

```
installation
users ──< memberships >── organizations ──< projects ──< environments ──< sites ──< agents ──< agent_certificates
  │            │                │                                          │          │
  │            └ custom_roles   ├ invitations, api_keys, audit_log         │          ├ usage_streams ──< usage_minutes, usage_gaps, usage_conflicts
  ├ sessions                    ├ support_grants >── platform_staff        │          └ agent_commands
  ├ recovery_codes              ├ ai_settings, ai_budget ──< ai_reservations
  └ email_tokens                ├ usage_settings, alert_rules ──< alerts ──< alert_deliveries >── alert_endpoints
                                └ exports                                  │
                                                                           ├ policy_drafts, policy_tests, policy_versions ──< policy_rollout ──< policy_canary_agents
                                                                           ├ events ──< event_disputes
                                                                           ├ connectors ──< connector_versions
                                                                           ├ restriction_previews ──< managed_restrictions
                                                                           ├ ai_samples, ai_recommendations
                                                                           ├ enrollment_codes, join_tokens
                                                                           └ usage_site_minutes, usage_route_minutes, usage_site_hours, usage_route_hours, usage_site_days, refusal_hours, refusal_source_hours
```

## Installation

`installation` is a single row (`singleton` primary key) with the installation ID. `setup_codes` holds the digest of the single-use setup link of the first administrator.

- Owner: installation.
- Retention: `installation` is permanent. A new setup link replaces every earlier `setup_codes` row; a code expires after 30 minutes.

## Organisation

`organizations` (`id` uuid) is the tenant. Every other tenant table points at it through `org_id`.

- Owner: itself.
- Retention: kept until an owner deletes the organisation. Deletion sets the status `deleted`, revokes agent certificates, keys, invitations and enrollment codes and removes export files, usage rows and alert rows; the organisation then answers 404 to its members ([accounts.md](accounts.md)). An organisation whose only member never confirmed the e-mail address is removed together with that account after 48 hours.

## User, membership and role

`users` (`id` uuid) are global accounts. `memberships` (`org_id`, `user_id`) joins a user to an organisation with a built-in `role`, optionally a `custom_role_id` and optionally one `environment_id` that scopes the member. `custom_roles` (`id`, `org_id`) are named permission sets of one organisation. `invitations` (`id`, `org_id`) are pending memberships bound to an e-mail address. `platform_staff` (`user_id`) marks staff accounts; `support_grants` (`id`, `org_id`, `staff_user_id`) is the time-limited permission an organisation gives one staff member to read its events.

Sign-in state: `sessions` (panel sessions, `id`, `user_id`), `recovery_codes` (`user_id`, `code_hash`), `email_tokens` (verification and reset), `auth_attempts` (attempt counters per bucket) and `mailbox` (every outgoing mail with its organisation where known, the organisation whose server delivers it, and its delivery state, attempts and last error code). `mail_settings` holds the mail server of an organisation (`org_id`, host, port, security, username, sealed password, sender, revision) under the organisation's row-level security.

- Owner: users are owned by nobody; memberships, custom roles, invitations and support grants by the organisation; sessions, recovery codes and e-mail tokens by the user.
- Retention: a membership lives until the member is removed or the organisation or user is deleted. An invitation is valid for 7 days and stays as a row with its organisation. A panel session ends after its idle or absolute lifetime (12 hours absolute) and is removed with its user. E-mail tokens and support grants carry `expires_at` and are ignored afterwards. `auth_attempts` rows are deleted when their window has passed. An unconfirmed account is deleted after 48 hours.

## Project, environment and site

`projects` (`id`, `org_id`) group `environments` (`id`, `org_id`, `project_id`); an environment has a kind such as production or test. `sites` (`id`, `org_id`, `environment_id`) is one protected domain with its origin and ownership verification state.

- Owner: organisation, project and environment respectively.
- Retention: with its owner. Nothing expires them.

## Agent

`agents` (`id`, `org_id`, `site_id`) is one enrolled agent with its last report, the applied policy serial and, when it joined with a token, `join_token_id`. `agent_certificates` (`serial`, `org_id`, `agent_id`) records every issued client certificate and its revocation. `enrollment_codes` (single-use, per site) and `join_tokens` (multi-use, per site, between 1 hour and 90 days) admit new agents. `agent_commands` (`id`, `org_id`, `site_id`) are instructions the control plane hands to agents on their next link round.

- Owner: site.
- Retention: an agent that stopped reporting is removed after `CONTROL_AGENT_RETENTION` (default 7 days, `off` disables it); its certificates go with it. Enrollment codes, join tokens and agent commands carry `expires_at` and are refused afterwards; the rows stay with the site.

## Endpoint

An endpoint is a route of a site: method, path template, fields, types and limits. It has no table of its own. Routes are part of the policy document, stored inside `policy_drafts.document` while edited and inside the signed envelope of a `policy_versions` row once built. Counters and refusal records refer to an endpoint by its `route_id` text.

- Owner: site, through the draft or version that contains it.
- Retention: that of the draft or version.

## Policy version

`policy_drafts` (`site_id`) is the one editable document of a site. `policy_tests` (`id`, `org_id`, `site_id`) are saved test requests. `policy_versions` (`id`, `org_id`, `site_id`) is an immutable built bundle with its serial, label, state (`built`, `tested`, `observing`, `approved`, `canary`, `active`, `superseded`, `failed`), signed envelope, `created_by`, `approved_by` and, for a rollback, `rollback_of`.

- Owner: site.
- Retention: with its site. Versions are never deleted on their own, so that every decision can be traced to the bundle that produced it.

## Publication

`policy_rollout` (`site_id`) names the `active_version`, `canary_version` and `shadow_version` of a site. `policy_canary_agents` (`site_id`, `agent_id`) lists the agents that receive the canary version. An agent is offered the canary version when it is in that list, otherwise the active one.

- Owner: site.
- Retention: one row per site, updated in place; canary rows are deleted when the canary step ends. The history of publications is in the audit log.

## Decision and enforcement result

A decision is made in the agent for every request and is not written to SQL per request. Two things reach the database:

- Counters: every request is counted in the agent's minute record and delivered as `usage_minutes` (see Usage summary).
- Records: a refusal, an observed would-be refusal and, only when sampling is switched on, an allowed request are delivered as one row of `events`.

`events` (`id`, unique per `org_id`, `agent_id`, `request_id`) holds the decision (`decision_id`, `route_id`, `policy_version`, `mode`, `action`, `would_action`, `origin`, `severity`, `reason_code`, `rule_id`, `field`) and the result of the same request (`http_status`) with the client address and the opaque session and subject references. The interface shows the client address masked. Whether a refusal was counted towards a threshold is part of the agent's own record and of the counters in the state store, not a column of this table. `event_disputes` (`org_id`, `event_id`) marks a record as a suspected false positive.

- Owner: site and agent; `environment_id` is stored on the row.
- Retention: `usage_settings.event_days`, default 7 days, 1 to 90 per organisation. Disputes stay with their site. Raw request bodies are never stored.

## Incident

Threshold incidents (a visitor crossing a refusal threshold) are created by the agents and kept in the state store with the counters; they are read through the agent's internal endpoints ([sessions-and-enforcement.md](sessions-and-enforcement.md)). In SQL, the operator-facing form of an incident is an alert: `alert_rules` (`id`, `org_id`) define conditions, `alerts` (`id`, `org_id`, `rule_id`) are fired instances, `alert_endpoints` are webhook receivers, `alert_deliveries` (`id`, `alert_id`, `endpoint_id`) are delivery attempts and `alert_state` is the evaluation cursor per organisation.

- Owner: organisation.
- Retention: resolved alerts and finished deliveries are deleted 30 days after they ended; rules and endpoints stay until deleted by a member; all of them are removed when the organisation is deleted.

## Security session

The security session of a visitor is a signed cookie verified by the agent. Only the revocation list is stored, in the state store. Nothing about it is written to SQL except the opaque `session_ref` on a refusal record.

- Owner: site (the key is per environment).
- Retention: 30 minutes of inactivity, 24 hours absolute; a revocation entry lives until the end of the absolute lifetime of the session it revokes.

## Restriction

Local restrictions (a session or address restricted on a route after a threshold) are created atomically in the state store and held in memory by the agents. `restriction_previews` (`id`, `org_id`, `site_id`) is the computed effect of a manual network-level restriction before it is confirmed; `managed_restrictions` (`id`, `org_id`, `site_id`, `preview_id`) is the confirmed restriction with its address, scope, state, `created_by`, `approved_by`, `expires_at` and the list of external actions.

- Owner: site.
- Retention: a local restriction ends at its expiry time in the state store (10 minutes for a session restriction by default). A preview expires at `expires_at`. A managed restriction moves to `expired` or `revoked` and the row stays with its site as a record.

## Firewall connector and task

`connectors` (`id`, `org_id`, `site_id`) is one configured external firewall; `connector_versions` (`connector_id`, `version`) are its immutable configurations with their test results. Provider credentials are not in the database; they are files in the worker vault.

A firewall task (add, verify or remove one address at one provider) is not a SQL row. The agent writes the plan to the state store, the worker leases and executes it there, and both read the same action record ([waf-connectors.md](waf-connectors.md)). The outcome is copied into `managed_restrictions.actions` for restrictions created from the panel.

- Owner: connectors belong to a site; tasks belong to the tenant and environment the worker serves.
- Retention: connectors with their site (a deleted connector keeps its row in state `deleted`). Tasks live only in the state store; their lifetime there is described in [waf-connectors.md](waf-connectors.md) and is not restated here.

## Model evaluation

`ai_settings` (`org_id`) holds the consents and the provider choice, `ai_health` the provider state. `ai_samples` (`org_id`, `id`) is one masked sample sent for background review with its scores, token counts and cost. `ai_recommendations` (`id`, `org_id`, `site_id`) is a drafted rule or finding derived from samples. `ai_budget` (`org_id`, `month`) and `ai_reservations` (`id`, `org_id`, `month`) account for spending against the monthly ceiling.

- Owner: organisation; samples and recommendations also name their site.
- Retention: finished samples and expired reservations are deleted after 7 days. Recommendations and budget months stay with the organisation.

## Usage summary

`usage_streams` (`org_id`, `agent_id`, `epoch`) is one unbroken sequence of minute records of an agent; `usage_minutes` (`org_id`, `agent_id`, `epoch`, `seq`) are the delivered records, `usage_gaps`, `usage_epoch_changes` and `usage_conflicts` record what is missing or contradictory. From them the control plane maintains `usage_site_minutes` and `usage_route_minutes`, the hourly rollups `usage_site_hours` and `usage_route_hours`, the daily `usage_site_days`, and from refusal records `refusal_hours` and `refusal_source_hours`. `usage_settings` (`org_id`) holds the retention of the organisation and `usage_load` its intake counters. These tables are a ledger for visibility only; there are no quotas or limits attached to them.

- Owner: agent for streams and minute records, site for the summaries.
- Retention: minute rows `usage_settings.minute_days`, default 90 days (7 to 400); before they are deleted they are folded into daily rows, which are kept `summary_days`, default 400 days. Hourly rollups are removed together with the minutes or refusal records they were built from. Gaps, epoch changes and conflicts are removed with the minute rows of their range.

## Audit record

`audit_log` (`id`, `org_id`) records every state-changing action: actor type and ID, action, target type and ID, a summary without secrets, an optional reason, the address and the time. `exports` (`id`, `org_id`, `requested_by`) are requested data exports with an expiry.

- Owner: organisation.
- Retention: the application role can insert audit rows but not update or delete them, and no cleanup job removes them; they go only when the organisation row itself is removed. Export files expire at `expires_at` and are deleted when the organisation is deleted.

## What is not stored

- Raw requests and response bodies.
- Request content of allowed traffic: without sampling an allowed request leaves only a counter.
- Provider credentials, private keys and passwords in clear text; the database holds digests, the secrets volume and the worker vault hold files.
