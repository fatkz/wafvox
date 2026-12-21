"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { DataTable, EmptyState, StatTile, StateBadge, TabPanel, Tabs } from "@/components/kit";
import type { Column } from "@/components/kit";
import { useSession } from "@/components/session";
import {
  Button,
  ErrorNotice,
  FieldAction,
  FieldRow,
  Notice,
  SelectField,
  TextField,
  TextLink,
} from "@/components/ui";
import { ResourceView, useResource, useUrlFilters, useWorkspace } from "@/components/workspace/context";
import { Provisional } from "@/components/workspace/overview";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import type { LedgerRoute, LedgerStream, LedgerSummary, LedgerTotals } from "@/lib/api/usage";
import type { ReconcileCheck, ReconcileVerdict } from "@/lib/api/usage";
import type { FilterSchema } from "@/lib/filters";
import { rangeBounds } from "@/lib/range";
import { verdictState } from "@/lib/views/traffic";

const VIEWS = ["summary", "routes", "gaps", "reconcile"] as const;
type ViewId = (typeof VIEWS)[number];
const PERIODS = ["hour", "day", "month"] as const;
type Period = (typeof PERIODS)[number];

const USAGE_FILTERS = {
  view: { kind: "enum", values: VIEWS },
  period: { kind: "enum", values: PERIODS },
} as const satisfies FilterSchema;

function minute(iso: string): string {
  const at = new Date(iso);
  at.setUTCSeconds(0, 0);
  return at.toISOString();
}

function totalsTiles(totals: LedgerTotals) {
  return [
    { id: "requests", value: totals.requests },
    { id: "blocked", value: totals.blocked },
    { id: "observed", value: totals.observed },
    { id: "unavailable", value: totals.unavailable },
    { id: "origin_attempts", value: totals.origin_attempts },
  ] as const;
}

function Summary() {
  const { t, number, time } = useApp();
  const { sites } = useSession();
  const { environment } = useWorkspace();
  const [filters, setFilters] = useUrlFilters(USAGE_FILTERS);
  const period: Period = PERIODS.find((item) => item === filters.period) ?? "day";
  const state = useResource(`ledger-summary:${environment}:${period}`, (signal) =>
    api.ledger.summary({ period, environment: environment || undefined }, signal),
  );
  const hostname = (id: string) => sites?.find((item) => item.site.id === id)?.site.hostname ?? id;
  const columns: Column<{ site_id: string } & LedgerTotals>[] = [
    { id: "site", header: t("site.label"), cell: (row) => hostname(row.site_id) },
    { id: "requests", header: t("usage.requests"), align: "end", cell: (row) => number(row.requests) },
    { id: "blocked", header: t("overview.blocked"), align: "end", cell: (row) => number(row.blocked) },
    { id: "observed", header: t("overview.wouldBlock"), align: "end", cell: (row) => number(row.observed) },
    {
      id: "origin",
      header: t("usage.total.origin_attempts"),
      align: "end",
      cell: (row) => number(row.origin_attempts),
    },
    { id: "records", header: t("usage.records"), align: "end", cell: (row) => number(row.records) },
  ];
  return (
    <>
      <div className="w-56 max-w-full">
        <SelectField
          label={t("usage.periodLabel")}
          value={period}
          onChange={(event) => setFilters({ period: event.target.value === "day" ? "" : event.target.value })}
          testId="ledger-period"
        >
          {PERIODS.map((item) => (
            <option key={item} value={item}>
              {t(`usage.periodOption.${item}`)}
            </option>
          ))}
        </SelectField>
      </div>
      <ResourceView state={state} rows={3}>
        {(data: LedgerSummary) => (
          <>
            <Provisional view={data} />
            <dl
              className="grid grid-cols-2 divide-x divide-y divide-line rounded-lg border border-line bg-surface lg:grid-cols-5 lg:divide-y-0"
              data-testid="ledger-totals"
            >
              {totalsTiles(data.totals).map((tile) => (
                <StatTile
                  key={tile.id}
                  label={t(`usage.total.${tile.id}`)}
                  value={number(tile.value)}
                  testId={`ledger-${tile.id}`}
                />
              ))}
            </dl>
            <p className="tabular text-xs text-muted">
              {t("usage.period", { from: time(data.from), to: time(data.to) })}
            </p>
            {(data.sites ?? []).length === 0 ? (
              <EmptyState
                title={t("usage.ledgerEmptyTitle")}
                lead={t("usage.ledgerEmptyLead")}
                testId="ledger-empty"
              />
            ) : (
              <DataTable
                label={t("usage.bySite")}
                columns={columns}
                rows={data.sites ?? []}
                rowKey={(row) => row.site_id}
                testId="ledger-sites"
              />
            )}
          </>
        )}
      </ResourceView>
    </>
  );
}

function Routes() {
  const { t, number } = useApp();
  const { sites } = useSession();
  const { range, environment } = useWorkspace();
  const state = useResource(
    `ledger-routes:${environment}:${range.preset}:${range.from}:${range.to}`,
    (signal) => {
      const bounds = rangeBounds(range, new Date());
      return api.ledger.routes(
        {
          from: minute(bounds.from),
          to: minute(bounds.to),
          environment: environment || undefined,
          limit: 50,
        },
        signal,
      );
    },
  );
  const hostname = (id: string) => sites?.find((item) => item.site.id === id)?.site.hostname ?? id;
  const columns: Column<LedgerRoute>[] = [
    { id: "site", header: t("site.label"), cell: (row) => hostname(row.site_id) },
    { id: "route", header: t("events.route"), mono: true, cell: (row) => row.route_id },
    { id: "requests", header: t("usage.requests"), align: "end", cell: (row) => number(row.requests) },
    { id: "blocked", header: t("overview.blocked"), align: "end", cell: (row) => number(row.blocked) },
    { id: "observed", header: t("overview.wouldBlock"), align: "end", cell: (row) => number(row.observed) },
    {
      id: "origin",
      header: t("usage.total.origin_attempts"),
      align: "end",
      cell: (row) => number(row.origin_attempts),
    },
  ];
  return (
    <ResourceView
      state={state}
      rows={4}
      isEmpty={(data) => (data.items ?? []).length === 0}
      empty={
        <EmptyState
          title={t("usage.ledgerEmptyTitle")}
          lead={t("usage.ledgerEmptyLead")}
          testId="routes-empty"
        />
      }
    >
      {(data) => (
        <>
          {data.truncated ? (
            <Notice tone="info" testId="routes-truncated">
              {t("usage.routesTruncated")}
            </Notice>
          ) : null}
          <DataTable
            label={t("usage.view.routes")}
            columns={columns}
            rows={data.items ?? []}
            rowKey={(row) => `${row.site_id}:${row.route_id}`}
            testId="ledger-routes"
          />
        </>
      )}
    </ResourceView>
  );
}

function Gaps() {
  const { t, number, time } = useApp();
  const { sites } = useSession();
  const { environment } = useWorkspace();
  const state = useResource(`ledger-gaps:${environment}`, (signal) =>
    api.ledger.gaps({ environment: environment || undefined }, signal),
  );
  const hostname = (id: string) => sites?.find((item) => item.site.id === id)?.site.hostname ?? id;
  const columns: Column<LedgerStream>[] = [
    { id: "agent", header: t("events.agent"), mono: true, cell: (row) => row.agent_id },
    { id: "site", header: t("site.label"), cell: (row) => hostname(row.site_id) },
    { id: "records", header: t("usage.records"), align: "end", cell: (row) => number(row.records) },
    { id: "missing", header: t("usage.missing"), align: "end", cell: (row) => number(row.missing) },
    {
      id: "gaps",
      header: t("usage.openGaps"),
      cell: (row) => (
        <StateBadge state={row.open_gaps > 0 ? "review" : "allow"} testId="stream-gaps">
          {row.open_gaps > 0 ? t("usage.gapCount", { n: row.open_gaps }) : t("usage.noGap")}
        </StateBadge>
      ),
    },
    {
      id: "last",
      header: t("usage.lastMinute"),
      cell: (row) => <span className="tabular">{time(row.last_minute)}</span>,
    },
  ];
  return (
    <ResourceView
      state={state}
      rows={4}
      isEmpty={(data) => (data.streams ?? []).length === 0}
      empty={
        <EmptyState title={t("usage.gapsEmptyTitle")} lead={t("usage.gapsEmptyLead")} testId="gaps-empty" />
      }
    >
      {(data) => (
        <>
          <p className="max-w-3xl text-sm text-muted">{t("usage.gapsLead")}</p>
          {(data.epoch_changes ?? []).length > 0 ? (
            <Notice tone="warn" title={t("usage.epochTitle")} testId="gaps-epoch">
              {t("usage.epochLead", { n: (data.epoch_changes ?? []).length })}
            </Notice>
          ) : null}
          {(data.conflicts ?? []).length > 0 ? (
            <Notice tone="warn" title={t("usage.conflictTitle")} testId="gaps-conflict">
              {t("usage.conflictLead", { n: (data.conflicts ?? []).length })}
            </Notice>
          ) : null}
          <DataTable
            label={t("usage.view.gaps")}
            columns={columns}
            rows={data.streams ?? []}
            rowKey={(row) => `${row.agent_id}:${row.epoch}`}
            testId="ledger-streams"
          />
        </>
      )}
    </ResourceView>
  );
}

function Reconcile() {
  const { t, number, time, label } = useApp();
  const { sites } = useSession();
  const { range } = useWorkspace();
  const [site, setSite] = useState("");
  const [origin, setOrigin] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [verdict, setVerdict] = useState<ReconcileVerdict | null>(null);
  const chosen = site || sites?.[0]?.site.id || "";
  const originValid = origin.trim() === "" || /^[0-9]{1,15}$/.test(origin.trim());
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    setVerdict(null);
    try {
      const bounds = rangeBounds(range, new Date());
      setVerdict(
        await api.ledger.reconcile({
          site_id: chosen,
          from: minute(bounds.from),
          to: minute(bounds.to),
          ...(origin.trim() === "" ? {} : { origin: { requests: Number(origin.trim()) } }),
        }),
      );
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  const columns: Column<ReconcileCheck>[] = [
    { id: "class", header: t("usage.checkClass"), mono: true, cell: (row) => row.class },
    { id: "source", header: t("usage.checkSource"), mono: true, cell: (row) => row.source },
    { id: "ledger", header: t("usage.checkLedger"), align: "end", cell: (row) => number(row.ledger) },
    {
      id: "reference",
      header: t("usage.checkReference"),
      align: "end",
      cell: (row) => number(row.reference),
    },
    {
      id: "difference",
      header: t("usage.checkDifference"),
      align: "end",
      cell: (row) => number(row.difference),
    },
    {
      id: "accounted",
      header: t("usage.checkAccounted"),
      cell: (row) => (
        <StateBadge state={row.difference === 0 ? "allow" : row.accounted ? "info" : "block"}>
          {row.difference === 0
            ? t("usage.checkEqual")
            : row.accounted
              ? t("usage.checkExplained")
              : t("usage.checkOpen")}
        </StateBadge>
      ),
    },
  ];
  return (
    <>
      <p className="max-w-3xl text-sm text-muted">{t("usage.reconcileLead")}</p>
      <form
        onSubmit={submit}
        noValidate
        className="rounded-lg border border-line bg-surface p-3"
        data-testid="reconcile-form"
      >
        <FieldRow className="sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
          <SelectField
            label={t("site.label")}
            value={chosen}
            onChange={(event) => setSite(event.target.value)}
            testId="reconcile-site"
          >
            {(sites ?? []).map((item) => (
              <option key={item.site.id} value={item.site.id}>
                {item.site.hostname}
              </option>
            ))}
          </SelectField>
          <TextField
            label={t("usage.originCount")}
            hint={t("usage.originCountHint")}
            error={originValid ? undefined : t("usage.originCountError")}
            optional
            inputMode="numeric"
            value={origin}
            onChange={(event) => setOrigin(event.target.value)}
            testId="reconcile-origin"
          />
          <FieldAction>
            <Button
              type="submit"
              variant="primary"
              busy={busy}
              disabled={chosen === "" || !originValid}
              data-testid="reconcile-submit"
            >
              {t("usage.reconcileRun")}
            </Button>
          </FieldAction>
        </FieldRow>
      </form>
      <ErrorNotice error={error} testId="reconcile-error" />
      {verdict ? (
        <div className="flex flex-col gap-3" role="status" data-testid="reconcile-result">
          <div className="flex flex-wrap items-center gap-3">
            <StateBadge state={verdictState(verdict.verdict)} testId="reconcile-verdict">
              {label("reconcileVerdict", verdict.verdict)}
            </StateBadge>
            <span className="tabular text-xs text-muted">
              {t("usage.period", { from: time(verdict.from), to: time(verdict.to) })}
            </span>
          </div>
          {(verdict.causes ?? []).length > 0 ? (
            <ul className="flex flex-col gap-1 text-sm text-fg" aria-label={t("usage.causes")}>
              {(verdict.causes ?? []).map((cause) => (
                <li key={cause.code} className="flex flex-wrap items-baseline gap-2">
                  <code className="text-xs">{cause.code}</code>
                  <span>{label("reconcileCause", cause.code)}</span>
                  {cause.count > 0 ? <span className="tabular text-muted">{number(cause.count)}</span> : null}
                </li>
              ))}
            </ul>
          ) : null}
          <DataTable
            label={t("usage.checks")}
            columns={columns}
            rows={verdict.checks ?? []}
            rowKey={(row) => `${row.class}:${row.source}`}
            testId="reconcile-checks"
          />
        </div>
      ) : null}
    </>
  );
}

export function Usage() {
  const { t } = useApp();
  const [filters, setFilters] = useUrlFilters(USAGE_FILTERS);
  const view: ViewId = VIEWS.find((item) => item === filters.view) ?? "summary";
  return (
    <Screen crumb="nav.usage" title={t("usage.title")} lead={t("usage.lead")}>
      <p className="max-w-3xl text-sm text-muted" data-testid="usage-ledger-lead">
        {t("usage.ledgerLead")}{" "}
        <TextLink href="/app/settings?tab=retention" testId="usage-retention">
          {t("usage.openRetention")}
        </TextLink>
      </p>
      <Tabs
        label={t("usage.ledger")}
        base="usage"
        tabs={VIEWS.map((id) => ({ id, label: t(`usage.view.${id}`) }))}
        value={view}
        onChange={(next) => setFilters({ view: next === "summary" ? "" : next })}
      />
      <TabPanel base="usage" id={view}>
        {view === "summary" ? <Summary /> : null}
        {view === "routes" ? <Routes /> : null}
        {view === "gaps" ? <Gaps /> : null}
        {view === "reconcile" ? <Reconcile /> : null}
      </TabPanel>
    </Screen>
  );
}
