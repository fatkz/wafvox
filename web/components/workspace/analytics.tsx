"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import type { LoadState } from "@/components/hooks";
import { EmptyState, Icon, Switch, TimeSeries } from "@/components/kit";
import type { SeriesTone } from "@/components/kit";
import { useSession } from "@/components/session";
import { Button, Card, FieldAction, FieldRow, Notice, SelectField, TextLink, cx } from "@/components/ui";
import { ResourceView, useResource, useUrlFilters, useWorkspace } from "@/components/workspace/context";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import { csvHref } from "@/lib/api/analytics";
import type {
  AnalyticsApi,
  AnalyticsQuery,
  Breakdown,
  BreakdownItem,
  Delta,
  Outcome,
  OutcomeSeries,
  RefusalItem,
  RefusalTable,
  RefusalTableView,
} from "@/lib/api/analytics";
import type { FilterSchema } from "@/lib/filters";
import type { Key } from "@/lib/i18n/index";
import { can } from "@/lib/permissions";
import { rangeBounds } from "@/lib/range";
import type { RangeValue } from "@/lib/range";
import {
  STEP_CHOICES,
  createDebounce,
  deltaView,
  eventsHref,
  latencyLines,
  nextSort,
  provisional,
  rateValues,
  seriesEmpty,
  sortRows,
  spanSeconds,
  stackOffsets,
  stackOutcomes,
  stepAllowed,
} from "@/lib/views/analytics";
import type { SortState, StackedChart, StepChoice } from "@/lib/views/analytics";

const SETTLE_MS = 400;
const EPOCH = new Date(0);

const FILTERS = {
  site: { kind: "text", pattern: /^[0-9a-f-]{36}$/, max: 36 },
  step: { kind: "enum", values: ["minute", "hour", "day"] },
  compare: { kind: "enum", values: ["off"] },
} as const satisfies FilterSchema;

const LAYERS: Record<Outcome, { fill: string; tone: SeriesTone }> = {
  allowed: { fill: "fill-chart-allow", tone: "allow" },
  observed: { fill: "fill-chart-observe", tone: "observe" },
  blocked_validation: { fill: "fill-chart-review", tone: "review" },
  blocked_security: { fill: "fill-chart-block", tone: "block" },
  blocked_policy: { fill: "fill-chart-neutral", tone: "neutral" },
  blocked_restriction: { fill: "fill-chart-block opacity-60", tone: "block" },
  unavailable: { fill: "fill-chart-neutral opacity-50", tone: "neutral" },
};

interface Snapshot {
  org: string;
  environment: string;
  range: RangeValue;
  site: string;
  step: StepChoice;
  compare: boolean;
}

function useSettled(value: string): string {
  const [settled, setSettled] = useState(value);
  const [debounce] = useState(() =>
    createDebounce<string>(
      SETTLE_MS,
      setSettled,
      {
        set: (run, delay) => window.setTimeout(run, delay),
        clear: (handle) => window.clearTimeout(handle as number),
      },
      value,
    ),
  );
  useEffect(() => debounce.push(value), [debounce, value]);
  useEffect(() => () => debounce.cancel(), [debounce]);
  return settled;
}

function scope(snapshot: Snapshot): AnalyticsQuery {
  return {
    ...rangeBounds(snapshot.range, new Date()),
    environment: snapshot.environment || undefined,
    site: snapshot.site || undefined,
  };
}

function useFormat() {
  const { lang } = useApp();
  const locale = lang === "tr" ? "tr-TR" : "en-GB";
  return {
    percent: (value: number) =>
      new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 }).format(value),
    change: (value: number) =>
      new Intl.NumberFormat(locale, {
        style: "percent",
        maximumFractionDigits: 1,
        signDisplay: "exceptZero",
      }).format(value),
    ms: (value: number) =>
      new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 }).format(value),
  };
}

function DeltaHint(props: { delta: Delta | undefined; lowerIsBetter: boolean; points?: boolean }) {
  const { t } = useApp();
  const format = useFormat();
  const view = deltaView(props.delta, props.lowerIsBetter);
  if (view === null) {
    return null;
  }
  if (view.trend === "flat") {
    return <>{t("analytics.deltaFlat")}</>;
  }
  const text = props.points
    ? format.change(view.change)
    : view.ratio === null
      ? t("analytics.deltaNew")
      : format.change(view.ratio);
  return (
    <>
      {t("analytics.delta", { change: text })}{" "}
      <span className="sr-only">
        {view.favourable ? t("analytics.deltaBetter") : t("analytics.deltaWorse")}
      </span>
    </>
  );
}

function Tiles(props: { series: OutcomeSeries }) {
  const { t, number } = useApp();
  const format = useFormat();
  const { current, deltas } = props.series;
  const delta = (key: string) => deltas?.[key];
  const hint = (key: string, lowerIsBetter: boolean, points?: boolean) =>
    props.series.previous ? (
      <DeltaHint delta={delta(key)} lowerIsBetter={lowerIsBetter} points={points} />
    ) : undefined;
  const tiles: { id: string; label: string; value: string | undefined; unit?: string; hint: ReactNode }[] = [
    {
      id: "requests",
      label: t("analytics.requests"),
      value: number(current.totals.requests),
      hint: hint("requests", false),
    },
    {
      id: "refusals",
      label: t("analytics.refusals"),
      value: number(current.totals.refusals),
      hint: hint("refusals", true),
    },
    {
      id: "rate",
      label: t("analytics.refusalRate"),
      value: format.percent(current.totals.refusal_rate),
      hint: hint("refusal_rate", true, true),
    },
    {
      id: "latency",
      label: t("analytics.latencyP95"),
      value: current.latency_samples > 0 ? format.ms(current.latency_ms.p95) : undefined,
      unit: t("analytics.ms"),
      hint: hint("latency_p95_ms", true),
    },
  ];
  return (
    <dl
      className="grid grid-cols-2 divide-x divide-y divide-line rounded-lg border border-line bg-surface lg:grid-cols-4 lg:divide-y-0"
      data-testid="analytics-tiles"
    >
      {tiles.map((tile) => (
        <div key={tile.id} className="flex min-w-0 flex-col gap-1 px-4 py-3" data-testid={`tile-${tile.id}`}>
          <dt className="text-xs font-medium text-muted">{tile.label}</dt>
          <dd className="flex min-w-0 flex-wrap items-baseline gap-x-1.5">
            <span className="tabular min-w-0 text-2xl font-semibold tracking-tight break-all text-fg">
              {tile.value ?? t("common.none")}
            </span>
            {tile.value !== undefined && tile.unit ? (
              <span className="text-xs text-muted">{tile.unit}</span>
            ) : null}
          </dd>
          {tile.hint ? <dd className="text-xs text-muted">{tile.hint}</dd> : null}
        </div>
      ))}
    </dl>
  );
}

const CHART = { width: 720, height: 220, left: 48, right: 12, top: 12, bottom: 28 };

function Stacked(props: { chart: StackedChart; stepSeconds: number }) {
  const { t, number, time } = useApp();
  const router = useRouter();
  const { chart } = props;
  const count = chart.times.length;
  const plotWidth = CHART.width - CHART.left - CHART.right;
  const plotHeight = CHART.height - CHART.top - CHART.bottom;
  const max = Math.max(1, chart.max);
  const slot = count > 0 ? plotWidth / count : plotWidth;
  const bar = Math.max(1, slot * 0.8);
  const y = (value: number) => CHART.top + plotHeight - (value / max) * plotHeight;
  const bucket = (index: number) => {
    const from = chart.times[index] ?? "";
    const to = new Date(new Date(from).getTime() + props.stepSeconds * 1000)
      .toISOString()
      .replace(/\.\d{3}Z$/, "Z");
    return `/app/events?${new URLSearchParams({ from, to }).toString()}`;
  };
  const labels = count === 0 ? [] : [...new Set([0, Math.floor((count - 1) / 2), count - 1])];
  const name = t("analytics.chartOutcomes");
  return (
    <figure className="flex flex-col gap-3" data-testid="chart-outcomes">
      <figcaption className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
        <span className="font-semibold text-fg">{name}</span>
        <span>{t("chart.unit", { unit: t("analytics.unitRequests") })}</span>
        <span>{t("chart.source", { source: t("analytics.sourceLedger") })}</span>
      </figcaption>
      <svg
        viewBox={`0 0 ${CHART.width} ${CHART.height}`}
        role="img"
        aria-label={name}
        className="h-auto w-full"
      >
        {[0, max / 2, max].map((tick) => (
          <g key={tick}>
            <line
              x1={CHART.left}
              x2={CHART.width - CHART.right}
              y1={y(tick)}
              y2={y(tick)}
              className="stroke-line"
              strokeWidth="1"
            />
            <text
              x={CHART.left - 6}
              y={y(tick) + 4}
              textAnchor="end"
              className="tabular fill-muted text-[11px]"
            >
              {number(Math.round(tick))}
            </text>
          </g>
        ))}
        {labels.map((index, position) => (
          <text
            key={index}
            x={CHART.left + index * slot + slot / 2}
            y={CHART.height - 8}
            textAnchor={position === 0 ? "start" : position === labels.length - 1 ? "end" : "middle"}
            className="tabular fill-muted text-[11px]"
          >
            {time(chart.times[index] ?? "")}
          </text>
        ))}
        {chart.times.map((stamp, index) => (
          <g key={stamp} className="cursor-pointer" onClick={() => router.push(bucket(index))}>
            <title>{`${time(stamp)}: ${number(chart.totals[index] ?? 0)}`}</title>
            {stackOffsets(chart, index)
              .filter((part) => part.end > part.start)
              .map((part) => (
                <rect
                  key={part.id}
                  x={CHART.left + index * slot + (slot - bar) / 2}
                  y={y(part.end)}
                  width={bar}
                  height={Math.max(0.5, y(part.start) - y(part.end))}
                  className={LAYERS[part.id].fill}
                />
              ))}
          </g>
        ))}
      </svg>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-fg" aria-label={t("chart.legend")}>
        {chart.layers.map((layer) => (
          <li key={layer.id} className="flex items-center gap-1.5">
            <svg viewBox="0 0 10 10" className="size-2.5" aria-hidden="true">
              <rect width="10" height="10" className={LAYERS[layer.id].fill} />
            </svg>
            {t(`analytics.outcome.${layer.id}`)}
          </li>
        ))}
      </ul>
      <details>
        <summary className="min-h-6 cursor-pointer text-xs font-medium text-link">{t("chart.table")}</summary>
        <div
          className="mt-2 max-w-full overflow-x-auto rounded-lg border border-line"
          role="region"
          tabIndex={0}
          aria-label={t("chart.tableLabel", { name })}
        >
          <table
            aria-label={t("chart.tableLabel", { name })}
            className="w-full min-w-max border-collapse text-left text-sm"
          >
            <thead>
              <tr>
                <th
                  scope="col"
                  className="border-b border-line bg-raised px-3 py-2 text-xs font-semibold text-muted"
                >
                  {t("chart.time")}
                </th>
                {chart.layers.map((layer) => (
                  <th
                    key={layer.id}
                    scope="col"
                    className="border-b border-line bg-raised px-3 py-2 text-right text-xs font-semibold text-muted"
                  >
                    {t(`analytics.outcome.${layer.id}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {chart.times.map((stamp, index) => (
                <tr key={stamp} className="border-b border-line last:border-b-0">
                  <td className="px-3 py-2">
                    <TextLink href={bucket(index)}>
                      <span className="tabular">{time(stamp)}</span>
                    </TextLink>
                  </td>
                  {chart.layers.map((layer) => (
                    <td key={layer.id} className="tabular px-3 py-2 text-right text-fg">
                      {number(layer.values[index] ?? 0)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}

function Charts(props: { series: OutcomeSeries }) {
  const { t } = useApp();
  const { series } = props;
  const points = series.current.points ?? [];
  const chart = stackOutcomes(points);
  const rates = rateValues(points);
  const earlier = rateValues(series.previous?.points);
  const latency = latencyLines(points);
  const times = points.map((point) => point.at);
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card className="min-w-0 xl:col-span-2">
        <Stacked chart={chart} stepSeconds={series.step_seconds} />
      </Card>
      <Card className="min-w-0">
        <div data-testid="chart-rate">
          <TimeSeries
            label={t("analytics.chartRate")}
            unit="%"
            source={t("analytics.sourceLedger")}
            note={series.previous ? t("analytics.comparedNote") : t("analytics.uncomparedNote")}
            times={times}
            series={[
              { id: "current", label: t("analytics.currentPeriod"), tone: "block", values: rates },
              ...(series.previous
                ? [
                    {
                      id: "previous",
                      label: t("analytics.previousPeriod"),
                      tone: "neutral" as const,
                      values: earlier,
                    },
                  ]
                : []),
            ]}
          />
        </div>
      </Card>
      <Card className="min-w-0">
        <div data-testid="chart-latency">
          {latency.measured ? (
            <TimeSeries
              label={t("analytics.chartLatency")}
              unit={t("analytics.ms")}
              source={t("analytics.sourceLedger")}
              note={t("analytics.latencyNote")}
              times={times}
              series={[
                { id: "p50", label: "p50", tone: "allow", values: latency.p50 },
                { id: "p95", label: "p95", tone: "review", values: latency.p95 },
                { id: "p99", label: "p99", tone: "block", values: latency.p99 },
              ]}
            />
          ) : (
            <p className="text-sm text-muted">{t("analytics.noLatency")}</p>
          )}
        </div>
      </Card>
    </div>
  );
}

interface SortColumn<T> {
  id: string;
  header: string;
  cell: (row: T) => ReactNode;
  value?: (row: T) => number | string;
  align?: "end";
  mono?: boolean;
}

function SortableTable<T>(props: {
  label: string;
  columns: readonly SortColumn<T>[];
  rows: readonly T[];
  rowKey: (row: T) => string;
  testId: string;
}) {
  const [sort, setSort] = useState<SortState>({ column: "", direction: "descending" });
  const column = props.columns.find((item) => item.id === sort.column);
  const rows = column?.value ? sortRows(props.rows, column.value, sort.direction) : props.rows;
  return (
    <div
      role="region"
      aria-label={props.label}
      tabIndex={0}
      className="max-w-full overflow-x-auto rounded-lg border border-line bg-surface"
      data-testid={props.testId}
    >
      <table aria-label={props.label} className="w-full min-w-max border-collapse text-left text-sm">
        <thead>
          <tr>
            {props.columns.map((item) => {
              const value = item.value;
              return (
                <th
                  key={item.id}
                  scope="col"
                  aria-sort={sort.column === item.id ? sort.direction : undefined}
                  className={cx(
                    "border-b border-line bg-raised px-3 py-1 text-xs font-semibold whitespace-nowrap text-muted",
                    item.align === "end" && "text-right",
                  )}
                >
                  {value ? (
                    <button
                      type="button"
                      onClick={() => {
                        const sample = props.rows[0];
                        setSort(
                          nextSort(sort, item.id, sample !== undefined && typeof value(sample) === "string"),
                        );
                      }}
                      className="inline-flex min-h-8 min-w-8 items-center gap-1 rounded-sm font-semibold hover:text-fg"
                    >
                      {item.header}
                      {sort.column === item.id ? (
                        <span aria-hidden="true">{sort.direction === "ascending" ? "▲" : "▼"}</span>
                      ) : null}
                    </button>
                  ) : (
                    item.header
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={props.rowKey(row)} className="border-b border-line last:border-b-0">
              {props.columns.map((item) => (
                <td
                  key={item.id}
                  className={cx(
                    "px-3 py-2 align-middle text-fg",
                    item.align === "end" && "tabular text-right",
                    item.mono && "font-mono text-xs",
                  )}
                >
                  {item.cell(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Linked(props: { filters: Record<string, string> | null | undefined; children: ReactNode }) {
  const href = eventsHref(props.filters);
  return href ? <TextLink href={href}>{props.children}</TextLink> : <>{props.children}</>;
}

function Download(props: { href: string; testId: string }) {
  const { t } = useApp();
  return (
    <a
      href={props.href}
      download=""
      className="inline-flex min-h-9 items-center gap-2 rounded-md border border-line-strong bg-surface px-3 text-sm font-medium text-fg hover:bg-raised"
      data-testid={props.testId}
    >
      <Icon name="external" />
      {t("analytics.downloadCsv")}
    </a>
  );
}

function Section(props: { title: string; lead?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-fg">{props.title}</h2>
          {props.lead ? <p className="text-xs text-muted">{props.lead}</p> : null}
        </div>
        {props.action}
      </div>
      {props.children}
    </section>
  );
}

function useBreakdown(
  api: AnalyticsApi,
  ready: boolean,
  base: string,
  snapshot: Snapshot,
  dimension: "route" | "site" | "outcome",
): LoadState<Breakdown> {
  return useResource(ready ? `analytics-${dimension}:${base}` : null, (signal) =>
    api.breakdown(dimension, scope(snapshot), signal),
  );
}

function useRefusals(
  api: AnalyticsApi,
  ready: boolean,
  base: string,
  snapshot: Snapshot,
  table: RefusalTable,
): LoadState<RefusalTableView> {
  return useResource(ready ? `analytics-refusals-${table}:${base}` : null, (signal) =>
    api.refusals(table, scope(snapshot), signal),
  );
}

function siteName(
  sites: { site: { id: string; hostname: string } }[] | undefined,
  id: string | null | undefined,
) {
  return sites?.find((item) => item.site.id === id)?.site.hostname ?? id ?? "";
}

export function Analytics() {
  const { t, number, label, time } = useApp();
  const format = useFormat();
  const { org, sites } = useSession();
  const { range, environment, refresh } = useWorkspace();
  const [filters, setFilters] = useUrlFilters(FILTERS);
  const orgId = org?.organization_id ?? "";
  const exportable = can(org, "event.export");
  const span = spanSeconds(rangeBounds(range, EPOCH).from, rangeBounds(range, EPOCH).to);
  const step = (filters.step || "auto") as StepChoice;
  const wanted: Snapshot = {
    org: orgId,
    environment,
    range,
    site: filters.site,
    step: stepAllowed(step, span) ? step : "auto",
    compare: filters.compare !== "off",
  };
  const settled = useSettled(JSON.stringify(wanted));
  const snapshot = JSON.parse(settled) as Snapshot;
  const ready = snapshot.org !== "";
  const base = [
    snapshot.org,
    snapshot.environment,
    snapshot.range.preset,
    snapshot.range.from,
    snapshot.range.to,
    snapshot.site,
  ].join("|");
  const series = useResource(
    ready ? `analytics-series:${base}|${snapshot.step}|${snapshot.compare}` : null,
    (signal) =>
      api.analytics.series(
        {
          ...scope(snapshot),
          step: snapshot.step === "auto" ? undefined : snapshot.step,
          compare: snapshot.compare,
        },
        signal,
      ),
  );
  const outcomes = useBreakdown(api.analytics, ready, base, snapshot, "outcome");
  const routes = useBreakdown(api.analytics, ready, base, snapshot, "route");
  const sitesTable = useBreakdown(api.analytics, ready, base, snapshot, "site");
  const reasons = useRefusals(api.analytics, ready, base, snapshot, "reason");
  const families = useRefusals(api.analytics, ready, base, snapshot, "family");
  const attacked = useRefusals(api.analytics, ready, base, snapshot, "route");
  const sources = useRefusals(api.analytics, ready, base, snapshot, "source");
  const visibleSites = (sites ?? []).filter(
    (item) => environment === "" || item.environment.id === environment,
  );
  const csv = (path: string, view: { from: string; to: string }, extra: Record<string, string> = {}) =>
    csvHref(
      orgId,
      path,
      {
        from: view.from,
        to: view.to,
        environment: snapshot.environment || undefined,
        site: snapshot.site || undefined,
      },
      extra,
    );
  const share = (value: number) => format.percent(value);

  const breakdownColumns = (kind: "route" | "site" | "outcome"): SortColumn<BreakdownItem>[] => [
    ...(kind === "route"
      ? [
          {
            id: "route",
            header: t("analytics.route"),
            mono: true,
            value: (row: BreakdownItem) => row.route_id ?? "",
            cell: (row: BreakdownItem) => <Linked filters={row.filters}>{row.route_id}</Linked>,
          },
          {
            id: "site",
            header: t("analytics.site"),
            value: (row: BreakdownItem) => siteName(sites, row.site_id),
            cell: (row: BreakdownItem) => siteName(sites, row.site_id),
          },
        ]
      : kind === "site"
        ? [
            {
              id: "site",
              header: t("analytics.site"),
              value: (row: BreakdownItem) => siteName(sites, row.site_id),
              cell: (row: BreakdownItem) => (
                <Linked filters={row.filters}>{siteName(sites, row.site_id)}</Linked>
              ),
            },
          ]
        : [
            {
              id: "outcome",
              header: t("analytics.outcomeColumn"),
              value: (row: BreakdownItem) => t(`analytics.outcome.${row.outcome ?? "allowed"}` as Key),
              cell: (row: BreakdownItem) => (
                <Linked filters={row.filters}>{label("analytics.outcome", row.outcome ?? "")}</Linked>
              ),
            },
          ]),
    {
      id: "requests",
      header: t("analytics.requests"),
      align: "end",
      value: (row) => row.requests,
      cell: (row) => number(row.requests),
    },
    ...(kind === "outcome"
      ? []
      : [
          {
            id: "refusals",
            header: t("analytics.refusals"),
            align: "end" as const,
            value: (row: BreakdownItem) => row.refusals,
            cell: (row: BreakdownItem) => number(row.refusals),
          },
          {
            id: "rate",
            header: t("analytics.refusalRate"),
            align: "end" as const,
            value: (row: BreakdownItem) => row.refusal_rate,
            cell: (row: BreakdownItem) => share(row.refusal_rate),
          },
        ]),
    {
      id: "share",
      header: t("analytics.share"),
      align: "end",
      value: (row) => row.share,
      cell: (row) => share(row.share),
    },
    ...(kind === "site"
      ? [
          {
            id: "p95",
            header: t("analytics.latencyP95Short"),
            align: "end" as const,
            value: (row: BreakdownItem) => row.latency_ms?.p95 ?? -1,
            cell: (row: BreakdownItem) => (row.latency_ms ? format.ms(row.latency_ms.p95) : t("common.none")),
          },
        ]
      : []),
  ];

  const lastSeen: SortColumn<RefusalItem> = {
    id: "last",
    header: t("analytics.lastSeen"),
    value: (row) => row.last_at,
    cell: (row) => <span className="tabular">{time(row.last_at)}</span>,
  };
  const refusalCount: SortColumn<RefusalItem>[] = [
    {
      id: "refusals",
      header: t("analytics.refusals"),
      align: "end",
      value: (row) => row.refusals,
      cell: (row) => number(row.refusals),
    },
    {
      id: "share",
      header: t("analytics.share"),
      align: "end",
      value: (row) => row.share,
      cell: (row) => share(row.share),
    },
  ];
  const refusalColumns: Record<RefusalTable, SortColumn<RefusalItem>[]> = {
    reason: [
      {
        id: "reason",
        header: t("analytics.reason"),
        mono: true,
        value: (row) => row.reason_code ?? "",
        cell: (row) => <Linked filters={row.filters}>{row.reason_code}</Linked>,
      },
      {
        id: "origin",
        header: t("analytics.origin"),
        value: (row) => row.origin ?? "",
        cell: (row) => label("analytics.originName", row.origin ?? ""),
      },
      ...refusalCount,
      {
        id: "routes",
        header: t("analytics.routes"),
        align: "end",
        value: (row) => row.routes,
        cell: (row) => number(row.routes),
      },
      lastSeen,
    ],
    family: [
      {
        id: "family",
        header: t("analytics.family"),
        value: (row) => label("analytics.familyName", row.family ?? ""),
        cell: (row) => (
          <Linked filters={row.filters}>{label("analytics.familyName", row.family ?? "")}</Linked>
        ),
      },
      ...refusalCount,
      {
        id: "rules",
        header: t("analytics.rules"),
        align: "end",
        value: (row) => row.rules,
        cell: (row) => number(row.rules),
      },
      {
        id: "top",
        header: t("analytics.topRule"),
        mono: true,
        value: (row) => row.top_rule ?? "",
        cell: (row) => row.top_rule || t("common.none"),
      },
    ],
    route: [
      {
        id: "route",
        header: t("analytics.route"),
        mono: true,
        value: (row) => row.route_id ?? "",
        cell: (row) => <Linked filters={row.filters}>{row.route_id}</Linked>,
      },
      {
        id: "site",
        header: t("analytics.site"),
        value: (row) => siteName(sites, row.site_id),
        cell: (row) => siteName(sites, row.site_id),
      },
      {
        id: "security",
        header: t("analytics.attacks"),
        align: "end",
        value: (row) => row.security,
        cell: (row) => number(row.security),
      },
      ...refusalCount,
      lastSeen,
    ],
    source: [
      {
        id: "address",
        header: t("analytics.address"),
        mono: true,
        value: (row) => row.client_address ?? "",
        cell: (row) => <Linked filters={row.filters}>{row.client_address}</Linked>,
      },
      ...refusalCount,
      {
        id: "security",
        header: t("analytics.attacks"),
        align: "end",
        value: (row) => row.security,
        cell: (row) => number(row.security),
      },
      {
        id: "validation",
        header: t("analytics.validation"),
        align: "end",
        value: (row) => row.validation,
        cell: (row) => number(row.validation),
      },
      lastSeen,
    ],
  };

  const breakdownSection = (
    kind: "route" | "site" | "outcome",
    state: LoadState<Breakdown>,
    testId: string,
    title: Key,
    lead?: Key,
  ) => (
    <Section
      title={t(title)}
      lead={lead ? t(lead) : undefined}
      action={
        exportable && state.data ? (
          <Download href={csv("breakdown", state.data, { dimension: kind })} testId={`csv-${testId}`} />
        ) : undefined
      }
    >
      <ResourceView
        state={state}
        rows={3}
        isEmpty={(data: Breakdown) => (data.items ?? []).length === 0}
        empty={<EmptyState title={t("analytics.tableEmpty")} testId={`table-${testId}-empty`} />}
      >
        {(data: Breakdown) => (
          <>
            <SortableTable
              label={t(title)}
              columns={breakdownColumns(kind)}
              rows={data.items ?? []}
              rowKey={(row) => row.key}
              testId={`table-${testId}`}
            />
            {data.unlisted.requests > 0 ? (
              <p className="text-xs text-muted" data-testid={`table-${testId}-unlisted`}>
                {t("analytics.unlisted", {
                  n: number(data.unlisted.requests),
                  refusals: number(data.unlisted.refusals),
                })}
              </p>
            ) : null}
          </>
        )}
      </ResourceView>
    </Section>
  );

  const refusalSection = (
    table: RefusalTable,
    state: LoadState<RefusalTableView>,
    testId: string,
    title: Key,
    lead?: Key,
  ) => (
    <Section
      title={t(title)}
      lead={lead ? t(lead) : undefined}
      action={
        exportable && state.data ? (
          <Download href={csv(`refusals/${table}`, state.data)} testId={`csv-${testId}`} />
        ) : undefined
      }
    >
      <ResourceView
        state={state}
        rows={3}
        isEmpty={(data: RefusalTableView) => (data.items ?? []).length === 0}
        empty={<EmptyState title={t("analytics.tableEmpty")} testId={`table-${testId}-empty`} />}
      >
        {(data: RefusalTableView) => (
          <>
            <SortableTable
              label={t(title)}
              columns={refusalColumns[table]}
              rows={data.items ?? []}
              rowKey={(row) => row.key}
              testId={`table-${testId}`}
            />
            {data.truncated ? (
              <p className="text-xs text-muted" data-testid={`table-${testId}-unlisted`}>
                {t("analytics.unlistedRefusals", { n: number(data.unlisted), rows: number(data.rows) })}
              </p>
            ) : null}
          </>
        )}
      </ResourceView>
    </Section>
  );

  const state = provisional(series.data?.current.state);
  return (
    <Screen
      crumb="analytics.nav"
      title={t("analytics.title")}
      lead={t("analytics.lead")}
      actions={
        <Button onClick={refresh} data-testid="refresh-analytics">
          <Icon name="refresh" />
          {t("common.refresh")}
        </Button>
      }
    >
      <Card>
        <FieldRow className="sm:grid-cols-2 lg:grid-cols-[minmax(0,18rem)_minmax(0,12rem)_auto]">
          <SelectField
            label={t("analytics.siteFilter")}
            value={filters.site}
            onChange={(event) => setFilters({ site: event.target.value })}
            testId="analytics-site"
          >
            <option value="">{t("analytics.allSites")}</option>
            {visibleSites.map((item) => (
              <option key={item.site.id} value={item.site.id}>
                {item.site.hostname}
              </option>
            ))}
          </SelectField>
          <SelectField
            label={t("analytics.step")}
            value={stepAllowed(step, span) ? step : "auto"}
            onChange={(event) =>
              setFilters({ step: event.target.value === "auto" ? "" : event.target.value })
            }
            testId="analytics-step"
          >
            {STEP_CHOICES.filter((choice) => stepAllowed(choice, span)).map((choice) => (
              <option key={choice} value={choice}>
                {t(`analytics.stepName.${choice}`)}
              </option>
            ))}
          </SelectField>
          <FieldAction>
            <Switch
              checked={filters.compare !== "off"}
              onChange={(next) => setFilters({ compare: next ? "" : "off" })}
              label={t("analytics.compare")}
              testId="analytics-compare"
            />
          </FieldAction>
        </FieldRow>
      </Card>
      {state === "complete" ? null : (
        <Notice
          tone="warn"
          title={t("analytics.provisionalTitle")}
          live="status"
          testId="analytics-provisional"
        >
          {t(`analytics.provisional.${state}`, { n: series.data?.current.state.open_gaps ?? 0 })}{" "}
          <TextLink href="/app/usage?view=gaps">{t("analytics.openGaps")}</TextLink>
        </Notice>
      )}
      <ResourceView state={series} rows={4}>
        {(data) => (
          <>
            <Tiles series={data} />
            {seriesEmpty(data) ? (
              <EmptyState
                title={t("analytics.emptyTitle")}
                lead={t("analytics.emptyLead")}
                testId="analytics-empty"
              />
            ) : (
              <Charts series={data} />
            )}
          </>
        )}
      </ResourceView>
      <div className="grid gap-6 xl:grid-cols-2">
        {breakdownSection(
          "outcome",
          outcomes,
          "outcomes",
          "analytics.outcomesTitle",
          "analytics.outcomesLead",
        )}
        {breakdownSection("site", sitesTable, "sites", "analytics.sitesTitle")}
      </div>
      {breakdownSection("route", routes, "routes", "analytics.routesTitle")}
      {refusalSection("reason", reasons, "reasons", "analytics.reasonsTitle")}
      {refusalSection("family", families, "families", "analytics.familiesTitle")}
      {refusalSection("route", attacked, "attacked", "analytics.attackedTitle", "analytics.attackedLead")}
      {refusalSection("source", sources, "sources", "analytics.sourcesTitle", "analytics.sourcesLead")}
    </Screen>
  );
}
