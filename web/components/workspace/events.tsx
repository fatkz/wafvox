"use client";

import { useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import Link from "next/link";
import { useApp } from "@/components/app";
import { DataTable, Drawer, EmptyState, Pagination, StateBadge, tableRowAt } from "@/components/kit";
import type { Column, DecisionState } from "@/components/kit";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  ErrorNotice,
  Fact,
  Facts,
  FieldAction,
  FieldRow,
  LinkButton,
  Notice,
  SelectField,
  TextAreaField,
  TextField,
  TextLink,
  cx,
} from "@/components/ui";
import {
  ResourceView,
  useCursor,
  useResource,
  useUrlDraft,
  useUrlFilters,
  useWorkspace,
} from "@/components/workspace/context";
import { RestrictFromEvent } from "@/components/restrictions/from-event";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import type { EventContext } from "@/lib/api/insight";
import type { EventDispute, SecurityEvent } from "@/lib/api/types";
import { routeState, sessionHistory, versionDrift, withheldNote } from "@/lib/views/context";
import { isAlias, shortAlias } from "@/lib/views/sessions";
import { afterOutsidePress } from "@/lib/views/outside";
import type { FilterSchema } from "@/lib/filters";
import { can } from "@/lib/permissions";
import { rangeBounds } from "@/lib/range";
import {
  CLIENT_ADDRESS,
  MAX_DISPUTE_NOTE,
  REASON_CODE,
  canDispute,
  disputeProblem,
  isClientAddress,
  isReasonCode,
  isRefusal,
} from "@/lib/views/events";

export const EVENT_FILTERS = {
  action: { kind: "enum", values: ["allow", "block", "rate_limit"] },
  route_id: { kind: "text", pattern: /^[A-Za-z0-9._~-]+$/, max: 100 },
  reason: { kind: "text", pattern: REASON_CODE, max: 64 },
  origin: { kind: "text", pattern: /^[a-z0-9_.-]+$/, max: 40 },
  session_ref: { kind: "text", pattern: /^[0-9a-f]{64}$/, max: 64 },
  site: { kind: "text", pattern: /^[0-9a-f-]{36}$/, max: 36 },
  client_address: { kind: "text", pattern: CLIENT_ADDRESS, max: 45 },
  before: { kind: "cursor" },
  event: { kind: "cursor" },
} as const satisfies FilterSchema;

const PAGE = 50;

export function decisionState(event: SecurityEvent): DecisionState {
  if (event.action === "block") {
    return "block";
  }
  if (event.action === "rate_limit") {
    return "review";
  }
  return event.would_action === "block" ? "observe" : "allow";
}

function Dispute(props: { event: SecurityEvent; dispute: EventDispute | null; onChanged: () => void }) {
  const { t, time } = useApp();
  const { org } = useSession();
  const toast = useToast();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const { event, dispute } = props;
  if (dispute !== null) {
    return (
      <Notice tone="info" title={t("events.disputedTitle")} testId="event-disputed">
        <p>{t("events.disputedLead", { at: time(dispute.at) })}</p>
        {dispute.note ? <p className="mt-1 break-words">{dispute.note}</p> : null}
      </Notice>
    );
  }
  if (!isRefusal(event)) {
    return null;
  }
  if (!canDispute(event, dispute, org)) {
    return (
      <p className="text-sm text-muted" data-testid="dispute-forbidden">
        {t("events.disputeForbidden")}
      </p>
    );
  }
  const invalid = disputeProblem(note);
  async function submit(submitted: FormEvent) {
    submitted.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await api.events.dispute(event.id, note.trim());
      toast("ok", t("events.disputeSaved"));
      props.onChanged();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      onSubmit={submit}
      noValidate
      className="flex flex-col gap-3 rounded-lg border border-line p-3"
      data-testid="dispute-form"
    >
      <h3 className="text-sm font-semibold text-fg">{t("events.disputeTitle")}</h3>
      <p className="text-xs text-muted">{t("events.disputeLead")}</p>
      <ErrorNotice error={error} testId="dispute-error" />
      <TextAreaField
        label={t("events.disputeNote")}
        hint={t("events.disputeNoteHint", { max: MAX_DISPUTE_NOTE })}
        error={invalid ? t("events.disputeNoteError", { max: MAX_DISPUTE_NOTE }) : undefined}
        optional
        value={note}
        onChange={(changed) => setNote(changed.target.value)}
        testId="dispute-note"
      />
      <div>
        <Button type="submit" busy={busy} disabled={invalid} data-testid="dispute-submit">
          {t("events.disputeSubmit")}
        </Button>
      </div>
    </form>
  );
}

function Withheld(props: { section: string }) {
  const { t } = useApp();
  return (
    <p
      className="rounded-md bg-raised px-3 py-2 text-xs text-muted"
      data-testid={`withheld-${props.section}`}
    >
      {t("events.withheld")}
    </p>
  );
}

function Section(props: { id: string; title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2" data-testid={`context-${props.id}`}>
      <h3 className="text-sm font-semibold text-fg">{props.title}</h3>
      {props.children}
    </section>
  );
}

function SiteLink(props: { site: string; href: string; testId: string; children: ReactNode }) {
  const { selectSite } = useSession();
  return (
    <Link
      href={props.href}
      prefetch={false}
      onClick={() => selectSite(props.site)}
      className="font-medium text-link underline underline-offset-2 hover:no-underline"
      data-testid={props.testId}
    >
      {props.children}
    </Link>
  );
}

function PolicySection(props: { context: EventContext }) {
  const { t } = useApp();
  const { policy, event } = props.context;
  const query = (values: Record<string, string>) => new URLSearchParams(values).toString();
  if (withheldNote(props.context, "policy")) {
    return (
      <Section id="policy" title={t("events.contextPolicy")}>
        <Withheld section="policy" />
      </Section>
    );
  }
  const state = routeState(policy);
  const drift = versionDrift(policy);
  return (
    <Section id="policy" title={t("events.contextPolicy")}>
      {state === "removed" ? (
        <Notice tone="warn" title={t("events.routeRemovedTitle")} testId="route-removed">
          {t("events.routeRemovedLead", { route: event.route_id, version: policy?.running?.label ?? "" })}
        </Notice>
      ) : null}
      {state === "unknown" && policy !== null ? (
        <Notice tone="info" testId="route-unknown">
          {t("events.routeUnknown")}
        </Notice>
      ) : null}
      {drift ? (
        <p className="text-xs text-muted" data-testid="version-drift">
          {t("events.versionDrift", drift)}
        </p>
      ) : null}
      <Facts>
        <Fact label={t("events.decidedBy")}>
          <code className="text-xs">
            {policy?.decided?.label ?? (event.policy_version || t("common.none"))}
          </code>
        </Fact>
        <Fact label={t("events.runningNow")}>
          <code className="text-xs">{policy?.running?.label ?? t("common.none")}</code>
        </Fact>
        <Fact label={t("events.reason")}>
          <code className="text-xs">{event.reason_code || t("common.none")}</code>
        </Fact>
        <Fact label={t("events.field")}>
          <code className="text-xs">{event.field || t("common.none")}</code>
        </Fact>
      </Facts>
      <div className="flex flex-wrap gap-2">
        {state === "removed" ? (
          <LinkButton href="/app/endpoints?view=versions" variant="primary" testId="event-open-rule">
            {t("events.openVersions")}
          </LinkButton>
        ) : (
          <LinkButton
            href={`/app/endpoints?${query({ route: event.route_id })}`}
            variant="primary"
            testId="event-open-rule"
          >
            {t("events.openRule")}
          </LinkButton>
        )}
        {event.reason_code ? (
          <LinkButton href={`/app/events?${query({ reason: event.reason_code })}`} testId="event-open-reason">
            {t("events.openReason", { reason: event.reason_code })}
          </LinkButton>
        ) : null}
        <LinkButton href="/app/endpoints?view=versions" testId="event-open-rollback">
          {t("events.openRollback")}
        </LinkButton>
      </div>
    </Section>
  );
}

function PlaceSection(props: { context: EventContext }) {
  const { t, time, label } = useApp();
  const { site, agent, event } = props.context;
  return (
    <>
      <Section id="site" title={t("site.label")}>
        {withheldNote(props.context, "site") ? (
          <Withheld section="site" />
        ) : site === null ? (
          <p className="text-sm text-muted">{t("events.siteGone")}</p>
        ) : (
          <>
            <Facts>
              <Fact label={t("onboarding.site.hostname")}>{site.hostname}</Fact>
              <Fact label={t("events.environment")}>
                {`${site.environment_name} · ${label("environmentKind", site.environment_kind)}`}
              </Fact>
            </Facts>
            <SiteLink site={site.id} href="/app/integrations" testId="event-open-site">
              {t("events.openSite", { site: site.name })}
            </SiteLink>
          </>
        )}
      </Section>
      <Section id="agent" title={t("events.agent")}>
        {withheldNote(props.context, "agent") ? (
          <Withheld section="agent" />
        ) : agent === null ? (
          <p className="text-sm text-muted">{t("events.agentGone")}</p>
        ) : (
          <>
            <Facts>
              <Fact label={t("integrations.agent")}>{agent.name}</Fact>
              <Fact label={t("integrations.health")}>{label("agentHealth", agent.health)}</Fact>
              <Fact label={t("events.version")}>
                <code className="text-xs">{agent.policy_version || t("common.none")}</code>
              </Fact>
              <Fact label={t("integrations.lastSeen")}>{time(agent.last_seen_at)}</Fact>
            </Facts>
            <SiteLink site={event.site_id} href="/app/integrations" testId="event-open-agent">
              {t("events.openAgent", { agent: agent.name })}
            </SiteLink>
          </>
        )}
      </Section>
    </>
  );
}

function RestrictionsSection(props: { context: EventContext }) {
  const { t, label, duration } = useApp();
  const items = props.context.restrictions ?? [];
  return (
    <Section id="restrictions" title={t("events.contextRestrictions")}>
      {withheldNote(props.context, "restrictions") ? (
        <Withheld section="restrictions" />
      ) : items.length === 0 ? (
        <p className="text-sm text-muted" data-testid="restrictions-none">
          {t("events.restrictionsNone")}
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {items.map((item) => (
            <li
              key={item.id}
              className="rounded-md border border-line p-3 text-sm"
              data-testid="linked-restriction"
            >
              <div className="flex flex-wrap items-center gap-2">
                <TextLink
                  href={`/panel/restrictions/${encodeURIComponent(item.id)}`}
                  testId="event-open-restriction"
                >
                  {item.address}
                </TextLink>
                <StateBadge state={item.state === "active" ? "block" : "neutral"}>
                  {label("restrictionState", item.state)}
                </StateBadge>
                <span className="tabular text-xs text-muted">{duration(item.remaining_seconds)}</span>
              </div>
              <p className="mt-1 text-xs text-muted">
                {t("events.linkedBy", {
                  how: (item.linked_by ?? []).map((how) => label("linkedBy", how)).join(", "),
                })}
              </p>
              {(item.tasks ?? []).length === 0 ? (
                <p className="mt-1 text-xs text-muted">{t("events.tasksNone")}</p>
              ) : (
                <ul className="mt-2 flex flex-col gap-1" aria-label={t("events.tasks")}>
                  {(item.tasks ?? []).map((task) => (
                    <li key={task.action_id} className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-medium text-fg">{task.provider}</span>
                      <span className="text-muted">{label("mode", task.mode)}</span>
                      <StateBadge
                        state={
                          task.state === "confirmed" ? "allow" : task.state === "failed" ? "block" : "review"
                        }
                      >
                        {label("targetState", task.state)}
                      </StateBadge>
                    </li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      )}
      <div>
        <SiteLink site={props.context.event.site_id} href="/app/waf-actions" testId="event-open-actions">
          {t("events.openActions")}
        </SiteLink>
      </div>
      <RestrictFromEvent event={props.context.event} />
    </Section>
  );
}

function SessionSection(props: { context: EventContext; onOpen: (id: number) => void }) {
  const { t, time, label, duration } = useApp();
  const { session, event } = props.context;
  if (session === null) {
    return (
      <Section id="session" title={t("events.contextSession")}>
        <p className="text-sm text-muted" data-testid="session-none">
          {t("events.sessionNone")}
        </p>
      </Section>
    );
  }
  const history = sessionHistory(session, event);
  return (
    <Section id="session" title={t("events.contextSession")}>
      <p className="text-xs text-muted">
        {t("events.sessionWindow", { window: duration(session.window_seconds) })}
      </p>
      {session.more_before ? <p className="text-xs text-muted">{t("events.sessionMoreBefore")}</p> : null}
      <ol className="flex flex-col" data-testid="session-history">
        {history.map((item) => (
          <li
            key={item.event.id}
            aria-current={item.current ? "true" : undefined}
            className={cx(
              "flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line py-1.5 text-sm last:border-b-0",
              item.current && "bg-raised font-medium",
            )}
          >
            {item.current ? (
              <span className="tabular text-xs">{time(item.event.at)}</span>
            ) : (
              <button
                type="button"
                onClick={() => props.onOpen(item.event.id)}
                className="tabular min-h-6 text-left text-xs font-medium text-link underline underline-offset-2"
                data-testid="history-open"
              >
                {time(item.event.at)}
              </button>
            )}
            <StateBadge state={decisionState(item.event)}>
              {decisionState(item.event) === "observe"
                ? t("events.wouldBlock")
                : label("eventAction", item.event.action)}
            </StateBadge>
            <code className="text-xs text-fg">{item.event.route_id}</code>
            <code className="text-xs text-muted">{item.event.reason_code}</code>
            {item.current ? <span className="text-xs text-muted">{t("events.thisEvent")}</span> : null}
          </li>
        ))}
      </ol>
      {session.more_after ? <p className="text-xs text-muted">{t("events.sessionMoreAfter")}</p> : null}
      <div>
        <LinkButton
          href={`/app/sessions?${new URLSearchParams({ session: session.session_ref }).toString()}`}
          testId="event-open-session"
        >
          {t("events.openSession")}
        </LinkButton>
      </div>
    </Section>
  );
}

function DetailPanel(props: { id: string; onOpen: (id: number) => void }) {
  const state = useResource(`event:${props.id}`, (signal) => api.events.context(Number(props.id), signal));
  return (
    <ResourceView state={state} rows={6}>
      {(data) => (
        <>
          <Detail event={data.event} />
          <Dispute event={data.event} dispute={data.dispute} onChanged={state.reload} />
          <PolicySection context={data} />
          <PlaceSection context={data} />
          <RestrictionsSection context={data} />
          <SessionSection context={data} onOpen={props.onOpen} />
        </>
      )}
    </ResourceView>
  );
}

function Detail(props: { event: SecurityEvent }) {
  const { t, time, label } = useApp();
  const { event } = props;
  return (
    <>
      <div className="flex flex-wrap gap-2">
        <StateBadge state={decisionState(event)} testId="event-decision">
          {label("eventAction", event.action)}
        </StateBadge>
        {event.would_action === "block" && event.action !== "block" ? (
          <StateBadge state="observe">{t("events.wouldBlock")}</StateBadge>
        ) : null}
      </div>
      <Facts>
        <Fact label={t("events.time")}>{time(event.at)}</Fact>
        <Fact label={t("events.requestId")}>
          <code className="text-xs break-all">{event.request_id}</code>
        </Fact>
        <Fact label={t("events.route")}>
          <code className="text-xs">{event.route_id}</code>
        </Fact>
        <Fact label={t("events.rule")}>
          <code className="text-xs">{event.rule_id || t("common.none")}</code>
        </Fact>
        <Fact label={t("events.field")}>
          <code className="text-xs">{event.field || t("common.none")}</code>
        </Fact>
        <Fact label={t("events.reason")}>
          <code className="text-xs">{event.reason_code || t("common.none")}</code>
        </Fact>
        <Fact label={t("events.version")}>
          <code className="text-xs">{event.policy_version || t("common.none")}</code>
        </Fact>
        <Fact label={t("events.mode")}>{label("routeMode", event.mode)}</Fact>
        <Fact label={t("events.origin")}>{label("eventOrigin", event.origin)}</Fact>
        <Fact label={t("events.status")}>{event.http_status}</Fact>
        <Fact label={t("events.session")}>
          <code className="text-xs break-all">{event.session_ref || t("common.none")}</code>
        </Fact>
      </Facts>
    </>
  );
}

function Export() {
  const { t, time } = useApp();
  const { org } = useSession();
  const { environment, range } = useWorkspace();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [done, setDone] = useState<{ id: string; rows: number; expires: string } | null>(null);
  if (!can(org, "event.export")) {
    return null;
  }
  async function run() {
    setBusy(true);
    setError(undefined);
    try {
      const result = await api.events.export({
        environment,
        format: "csv",
        ...rangeBounds(range, new Date()),
      });
      setDone({ id: result.id, rows: result.row_count, expires: result.expires_at });
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="flex flex-col gap-2">
      <div>
        <Button busy={busy} onClick={() => void run()} data-testid="events-export">
          {t("events.export")}
        </Button>
      </div>
      <ErrorNotice error={error} testId="export-error" />
      {done && org ? (
        <Notice
          tone="ok"
          title={t("events.exportReady", { n: done.rows })}
          live="status"
          testId="export-ready"
        >
          <a
            href={`/api/v1/orgs/${encodeURIComponent(org.organization_id)}/exports/${encodeURIComponent(done.id)}`}
            className="font-medium underline underline-offset-2"
          >
            {t("events.exportDownload")}
          </a>{" "}
          {t("events.exportExpires", { at: time(done.expires) })}
        </Notice>
      ) : null}
    </div>
  );
}

export function Events() {
  const { t, time, label } = useApp();
  const { range, environment } = useWorkspace();
  const [filters, setFilters] = useUrlFilters(EVENT_FILTERS);
  const { text, edit, commit } = useUrlDraft({
    route: filters.route_id,
    reason: filters.reason,
    session: filters.session_ref,
  });
  const [reasonError, setReasonError] = useState(false);
  const table = useRef<HTMLDivElement>(null);
  const cursor = useCursor(filters.before, (before) => setFilters({ before, event: "" }));
  const key = [
    "events",
    environment,
    range.preset,
    range.from,
    range.to,
    filters.action,
    filters.route_id,
    filters.reason,
    filters.origin,
    filters.session_ref,
    filters.site,
    filters.client_address,
    filters.before,
  ].join(":");
  const state = useResource(
    key,
    (signal) =>
      api.events.list(
        {
          environment: environment || undefined,
          action: filters.action,
          route_id: filters.route_id,
          reason: filters.reason,
          origin: filters.origin,
          session_ref: filters.session_ref,
          site: filters.site,
          client_address: isClientAddress(filters.client_address) ? filters.client_address : undefined,
          before: filters.before,
          limit: PAGE,
          ...rangeBounds(range, new Date()),
        },
        signal,
      ),
    { live: filters.before === "" },
  );

  function apply(event: FormEvent) {
    event.preventDefault();
    const reason = text.reason.trim();
    const refused = reason !== "" && !isReasonCode(reason);
    setReasonError(refused);
    if (refused) {
      return;
    }
    const next = { route: text.route.trim(), reason, session: text.session.trim() };
    cursor.reset();
    commit(next);
    setFilters({
      route_id: next.route,
      reason: next.reason,
      session_ref: next.session,
      before: "",
      event: "",
    });
  }

  const columns: Column<SecurityEvent>[] = [
    {
      id: "at",
      header: t("events.time"),
      cell: (row) => (
        <button
          type="button"
          onClick={() => setFilters({ event: String(row.id) })}
          className="tabular min-h-6 text-left font-medium text-link underline underline-offset-2"
          data-testid="event-open"
        >
          {time(row.at)}
        </button>
      ),
    },
    {
      id: "action",
      header: t("events.action"),
      cell: (row) => (
        <StateBadge state={decisionState(row)} testId="event-action">
          {row.would_action === "block" && row.action === "allow"
            ? t("events.wouldBlock")
            : label("eventAction", row.action)}
        </StateBadge>
      ),
    },
    { id: "route", header: t("events.route"), mono: true, cell: (row) => row.route_id },
    {
      id: "reason",
      header: t("events.reason"),
      mono: true,
      cell: (row) => row.reason_code || t("common.none"),
    },
    { id: "field", header: t("events.field"), mono: true, cell: (row) => row.field || t("common.none") },
    { id: "origin", header: t("events.origin"), cell: (row) => label("eventOrigin", row.origin) },
    { id: "status", header: t("events.status"), align: "end", cell: (row) => row.http_status },
    { id: "version", header: t("events.version"), mono: true, cell: (row) => row.policy_version },
    {
      id: "session",
      header: t("events.session"),
      cell: (row) =>
        isAlias(row.session_ref) ? (
          <TextLink
            href={`/app/sessions?${new URLSearchParams({ session: row.session_ref }).toString()}`}
            testId="event-session"
          >
            <code className="text-xs">{shortAlias(row.session_ref)}</code>
          </TextLink>
        ) : (
          t("common.none")
        ),
    },
  ];

  return (
    <Screen crumb="nav.events" title={t("events.title")} lead={t("events.lead")} actions={<Export />}>
      <form
        onSubmit={apply}
        noValidate
        className="flex flex-col gap-3 rounded-lg border border-line bg-surface p-3"
        data-testid="event-filters"
      >
        <FieldRow className="sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-[repeat(4,minmax(0,1fr))_auto]">
          <SelectField
            label={t("events.action")}
            value={filters.action}
            onChange={(event) => {
              cursor.reset();
              setFilters({ action: event.target.value, before: "", event: "" });
            }}
            testId="filter-action"
          >
            <option value="">{t("common.all")}</option>
            {EVENT_FILTERS.action.values.map((value) => (
              <option key={value} value={value}>
                {label("eventAction", value)}
              </option>
            ))}
          </SelectField>
          <TextField
            label={t("events.route")}
            value={text.route}
            maxLength={100}
            spellCheck={false}
            onChange={(event) => edit({ route: event.target.value })}
            testId="filter-route"
          />
          <TextField
            label={t("events.reason")}
            value={text.reason}
            maxLength={64}
            spellCheck={false}
            autoCapitalize="characters"
            error={reasonError ? t("events.reasonInvalid") : undefined}
            onChange={(event) => {
              setReasonError(false);
              edit({ reason: event.target.value });
            }}
            testId="filter-reason"
          />
          <TextField
            label={t("events.session")}
            value={text.session}
            maxLength={64}
            spellCheck={false}
            onChange={(event) => edit({ session: event.target.value })}
            testId="filter-session"
          />
          <FieldAction cell="sm:col-span-2 lg:col-span-4 xl:col-span-1">
            <Button type="submit" variant="primary" data-testid="filter-apply">
              {t("common.apply")}
            </Button>
            <Button
              onClick={() => {
                cursor.reset();
                setReasonError(false);
                commit({ route: "", reason: "", session: "" });
                setFilters({
                  action: "",
                  route_id: "",
                  reason: "",
                  origin: "",
                  session_ref: "",
                  site: "",
                  client_address: "",
                  before: "",
                  event: "",
                });
              }}
              data-testid="filter-clear"
            >
              {t("events.clear")}
            </Button>
          </FieldAction>
        </FieldRow>
        {isClientAddress(filters.client_address) ? (
          <p className="text-sm text-fg" data-testid="filter-address">
            {t("events.addressFilter", { address: filters.client_address })}
          </p>
        ) : null}
      </form>
      <ResourceView
        state={state}
        rows={8}
        isEmpty={(data) => (data.items ?? []).length === 0}
        empty={
          <EmptyState title={t("events.emptyTitle")} lead={t("events.emptyLead")} testId="events-empty" />
        }
      >
        {(data) => (
          <>
            <DataTable
              label={t("events.title")}
              columns={columns}
              rows={data.items ?? []}
              rowKey={(row) => String(row.id)}
              selected={filters.event === "" ? undefined : filters.event}
              regionRef={table}
              testId="events-table"
            />
            <Pagination
              label={t("events.pages")}
              summary={t("events.count", { n: (data.items ?? []).length })}
              onPrevious={cursor.previous}
              onNext={cursor.next(data.next_before)}
            />
          </>
        )}
      </ResourceView>
      <Drawer
        open={filters.event !== ""}
        title={t("events.detailTitle")}
        onClose={() => setFilters({ event: "" })}
        onOutside={(point) =>
          setFilters({ event: afterOutsidePress(filters.event, tableRowAt(table.current, point)) })
        }
        testId="event-drawer"
      >
        {filters.event === "" ? null : (
          <DetailPanel
            key={filters.event}
            id={filters.event}
            onOpen={(id) => setFilters({ event: String(id) })}
          />
        )}
      </Drawer>
    </Screen>
  );
}
