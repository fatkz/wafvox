"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { BarList, DataTable, EmptyState, Pagination, StatTile, StateBadge } from "@/components/kit";
import type { Column } from "@/components/kit";
import {
  Button,
  Card,
  Fact,
  FieldAction,
  FieldRow,
  Facts,
  Notice,
  TextField,
  TextLink,
} from "@/components/ui";
import {
  ResourceView,
  useCursor,
  useResource,
  useUrlDraft,
  useUrlFilters,
  useWorkspace,
} from "@/components/workspace/context";
import { decisionState } from "@/components/workspace/events";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import type { LinkedRestriction, SessionView } from "@/lib/api/insight";
import type { SecurityEvent } from "@/lib/api/types";
import type { FilterSchema } from "@/lib/filters";
import { rangeBounds } from "@/lib/range";
import { actionRows, isAlias, restrictionTone } from "@/lib/views/sessions";

const SESSION_FILTERS = {
  session: { kind: "text", pattern: /^[0-9a-f]{64}$/, max: 64 },
  before: { kind: "cursor" },
} as const satisfies FilterSchema;

const PAGE = 50;

function Restrictions(props: { items: LinkedRestriction[] | null }) {
  const { t, label, duration } = useApp();
  if (props.items === null) {
    return (
      <p className="rounded-md bg-raised px-3 py-2 text-xs text-muted" data-testid="withheld-restrictions">
        {t("events.withheld")}
      </p>
    );
  }
  if (props.items.length === 0) {
    return (
      <p className="text-sm text-muted" data-testid="session-restrictions-none">
        {t("sessions.restrictionsNone")}
      </p>
    );
  }
  return (
    <ul className="flex flex-col gap-2" data-testid="session-restrictions">
      {props.items.map((item) => (
        <li key={item.id} className="flex flex-wrap items-center gap-2 text-sm">
          <TextLink href={`/panel/restrictions/${encodeURIComponent(item.id)}`}>{item.address}</TextLink>
          <StateBadge state={item.state === "active" ? "block" : "neutral"}>
            {label("restrictionState", item.state)}
          </StateBadge>
          <span className="tabular text-xs text-muted">{duration(item.remaining_seconds)}</span>
          <span className="text-xs text-muted">
            {t("events.linkedBy", {
              how: (item.linked_by ?? []).map((how) => label("linkedBy", how)).join(", "),
            })}
          </span>
        </li>
      ))}
    </ul>
  );
}

function Summary(props: { view: SessionView }) {
  const { t, time, number, label } = useApp();
  const { view } = props;
  const routes: Column<{ route_id: string; events: number; blocked: number }>[] = [
    {
      id: "route",
      header: t("events.route"),
      mono: true,
      cell: (row) => (
        <TextLink href={`/app/endpoints?${new URLSearchParams({ route: row.route_id }).toString()}`}>
          {row.route_id}
        </TextLink>
      ),
    },
    { id: "events", header: t("sessions.events"), align: "end", cell: (row) => number(row.events) },
    { id: "blocked", header: t("overview.blocked"), align: "end", cell: (row) => number(row.blocked) },
  ];
  return (
    <>
      {view.truncated ? (
        <Notice tone="info" testId="session-truncated">
          {t("sessions.truncated")}
        </Notice>
      ) : null}
      <Card>
        <Facts>
          <Fact label={t("sessions.alias")}>
            <code className="text-xs break-all" data-testid="session-ref">
              {view.session_ref}
            </code>
          </Fact>
          <Fact label={t("sessions.firstSeen")}>{time(view.first_seen_at)}</Fact>
          <Fact label={t("sessions.lastSeen")}>{time(view.last_seen_at)}</Fact>
          <Fact label={t("sessions.restriction")} testId="session-restriction">
            <StateBadge state={restrictionTone(view.restriction.state)}>
              {label("sessionRestriction", view.restriction.state)}
            </StateBadge>
          </Fact>
          <Fact label={t("sessions.refused")}>{number(view.restriction.refused_events)}</Fact>
          <Fact label={t("sessions.lastRefused")}>{time(view.restriction.last_refused_at)}</Fact>
        </Facts>
      </Card>
      <dl
        className="grid grid-cols-2 divide-x divide-y divide-line rounded-lg border border-line bg-surface lg:grid-cols-4 lg:divide-y-0"
        data-testid="session-counts"
      >
        <StatTile label={t("sessions.events")} value={number(view.events)} testId="session-total" />
        {actionRows(view.by_action).map((row) => (
          <StatTile
            key={row.id}
            label={label("eventAction", row.id)}
            value={number(row.value)}
            testId={`session-${row.id}`}
          />
        ))}
      </dl>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="min-w-0">
          <h2 className="mb-3 text-sm font-semibold text-fg">{t("overview.reasons")}</h2>
          {(view.by_reason ?? []).length === 0 ? (
            <p className="text-sm text-muted">{t("traffic.noReasons")}</p>
          ) : (
            <BarList
              label={t("overview.reasons")}
              items={(view.by_reason ?? []).map((row) => ({
                id: row.reason_code,
                label: row.reason_code,
                value: row.events,
                tone: "neutral" as const,
              }))}
            />
          )}
        </Card>
        <Card className="min-w-0">
          <h2 className="mb-3 text-sm font-semibold text-fg">{t("sessions.operatorRestrictions")}</h2>
          <p className="mb-2 text-xs text-muted">{t("sessions.operatorRestrictionsLead")}</p>
          <Restrictions items={view.restriction.operator_restrictions} />
        </Card>
      </div>
      <h2 className="text-sm font-semibold text-fg">{t("sessions.routes")}</h2>
      <DataTable
        label={t("sessions.routes")}
        columns={routes}
        rows={view.routes ?? []}
        rowKey={(row) => row.route_id}
        testId="session-routes"
      />
    </>
  );
}

function Timeline(props: { events: SecurityEvent[] }) {
  const { t, time, label } = useApp();
  return (
    <ol
      className="flex flex-col rounded-lg border border-line bg-surface px-4"
      data-testid="session-timeline"
    >
      {props.events.map((event) => (
        <li
          key={event.id}
          className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-line py-2 text-sm last:border-b-0"
        >
          <span className="tabular text-xs text-muted">{time(event.at)}</span>
          <StateBadge state={decisionState(event)}>
            {decisionState(event) === "observe" ? t("events.wouldBlock") : label("eventAction", event.action)}
          </StateBadge>
          <code className="text-xs text-fg">{event.route_id}</code>
          <code className="text-xs text-muted">{event.reason_code}</code>
          <TextLink
            href={`/app/events?${new URLSearchParams({ event: String(event.id) }).toString()}`}
            testId="session-open-event"
          >
            {t("sessions.openEvent")}
          </TextLink>
        </li>
      ))}
    </ol>
  );
}

export function Sessions() {
  const { t } = useApp();
  const { range, environment } = useWorkspace();
  const [filters, setFilters] = useUrlFilters(SESSION_FILTERS);
  const { text: fields, edit, commit } = useUrlDraft({ session: filters.session });
  const [touched, setTouched] = useState(false);
  const cursor = useCursor(filters.before, (before) => setFilters({ before }));
  const text = fields.session;
  const valid = isAlias(text.trim());
  const state = useResource(
    filters.session === ""
      ? null
      : `session:${filters.session}:${environment}:${range.preset}:${range.from}:${range.to}:${filters.before}`,
    (signal) =>
      api.sessions.get(
        filters.session,
        {
          ...rangeBounds(range, new Date()),
          environment: environment || undefined,
          limit: PAGE,
          before: filters.before === "" ? undefined : Number(filters.before),
        },
        signal,
      ),
  );
  function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (valid) {
      cursor.reset();
      commit({ session: text.trim() });
      setFilters({ session: text.trim(), before: "" });
    }
  }
  return (
    <Screen crumb="nav.sessions" title={t("sessions.title")} lead={t("sessions.lead")}>
      <form
        onSubmit={submit}
        noValidate
        className="rounded-lg border border-line bg-surface p-3"
        data-testid="session-search"
      >
        <FieldRow className="grid-cols-[minmax(0,42rem)_auto]">
          <TextField
            label={t("sessions.alias")}
            hint={t("sessions.aliasHint")}
            error={touched && !valid ? t("sessions.aliasError") : undefined}
            value={text}
            maxLength={64}
            spellCheck={false}
            autoCapitalize="none"
            className="font-mono"
            onChange={(event) => edit({ session: event.target.value })}
            testId="session-alias"
          />
          <FieldAction>
            <Button type="submit" variant="primary" data-testid="session-submit">
              {t("common.search")}
            </Button>
          </FieldAction>
        </FieldRow>
      </form>
      {filters.session === "" ? (
        <EmptyState
          title={t("sessions.pickTitle")}
          lead={t("sessions.pickLead")}
          action={<TextLink href="/app/events">{t("overview.openEvents")}</TextLink>}
          testId="sessions-pick"
        />
      ) : isApiError(state.error, "SESSION_UNKNOWN") ? (
        <EmptyState
          title={t("sessions.unknownTitle")}
          lead={t("sessions.unknownLead")}
          action={<TextLink href="/app/events">{t("overview.openEvents")}</TextLink>}
          testId="session-unknown"
        />
      ) : (
        <ResourceView state={state} rows={6}>
          {(view) => (
            <>
              <Summary view={view} />
              <h2 className="text-sm font-semibold text-fg">{t("sessions.timeline")}</h2>
              {(view.items ?? []).length === 0 ? (
                <EmptyState
                  title={t("sessions.emptyTitle")}
                  lead={t("sessions.emptyLead")}
                  testId="sessions-empty"
                />
              ) : (
                <Timeline events={view.items ?? []} />
              )}
              <Pagination
                label={t("sessions.pages")}
                summary={t("events.count", { n: (view.items ?? []).length })}
                onPrevious={cursor.previous}
                onNext={cursor.next(view.next_before)}
              />
            </>
          )}
        </ResourceView>
      )}
    </Screen>
  );
}
