"use client";

import { useRouter } from "next/navigation";
import { useApp } from "@/components/app";
import {
  BarList,
  DataTable,
  EmptyState,
  Sparkline,
  StatTile,
  StateBadge,
  TimeSeries,
} from "@/components/kit";
import type { Column, SeriesTone } from "@/components/kit";
import { useSession } from "@/components/session";
import { Card, LinkButton, Notice, TextLink } from "@/components/ui";
import { ResourceView, useResource, useWorkspace } from "@/components/workspace/context";
import { decisionState } from "@/components/workspace/events";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import type { SecurityEvent } from "@/lib/api/types";
import type { MarkerPage, RestrictionFigures } from "@/lib/api/insight";
import type { LatencyStage, ReasonTotal, TrafficSeries, TrafficSummary } from "@/lib/api/usage";
import { listMarkers, placeMarkers } from "@/lib/views/markers";
import type { PlacedMarker } from "@/lib/views/markers";
import { rangeBounds } from "@/lib/range";
import { completeness, latencyRows, rejectionBreakdown, trafficChart } from "@/lib/views/traffic";
import type { LatencyRow, Outcome } from "@/lib/views/traffic";

const TONES: Record<Outcome, SeriesTone> = {
  allowed: "allow",
  blocked: "block",
  restriction_rejected: "neutral",
  would_block: "observe",
  unavailable: "review",
};

export function Provisional(props: { view: { complete: boolean; open_gaps: number } }) {
  const { t } = useApp();
  const state = completeness(props.view);
  if (state === "complete") {
    return null;
  }
  return (
    <Notice tone="warn" title={t("traffic.provisionalTitle")} live="status" testId="provisional">
      {state === "gaps"
        ? t("traffic.provisionalGaps", { n: props.view.open_gaps })
        : t("traffic.provisionalSettling")}{" "}
      <TextLink href="/app/usage?view=gaps">{t("traffic.openGaps")}</TextLink>
    </Notice>
  );
}

function Tiles(props: {
  summary: TrafficSummary;
  restrictions: RestrictionFigures | undefined;
  failed: boolean;
}) {
  const { t, number, label } = useApp();
  const { summary, restrictions } = props;
  const measured = summary.latency_samples > 0;
  return (
    <dl
      className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5 [&>div]:rounded-xl [&>div]:border [&>div]:border-line [&>div]:bg-surface [&>div]:shadow-sm"
      data-testid="overview-tiles"
    >
      <StatTile
        label={t("overview.rate")}
        value={summary.requests_per_second.toFixed(2)}
        unit={t("overview.rateUnit")}
        hint={t("overview.requestsHint", { n: number(summary.requests) })}
        testId="tile-rate"
      />
      <StatTile
        label={t("overview.blocked")}
        value={number(summary.blocked)}
        hint={t("overview.blockedHint")}
        testId="tile-blocked"
      />
      <StatTile
        label={t("overview.wouldBlock")}
        value={number(summary.would_block)}
        hint={t("overview.wouldBlockHint")}
        testId="tile-would-block"
      />
      <StatTile
        label={t("overview.restricted")}
        value={
          restrictions ? number(restrictions.refused_sessions) : props.failed ? t("common.none") : undefined
        }
        hint={
          restrictions
            ? restrictions.operator_restrictions
              ? t("overview.restrictedHint", {
                  window: label("restrictionWindow", restrictions.window),
                  addresses: number(restrictions.refused_addresses),
                  active: number(restrictions.operator_restrictions.active),
                })
              : t("overview.restrictedHintWithheld", {
                  window: label("restrictionWindow", restrictions.window),
                  addresses: number(restrictions.refused_addresses),
                })
            : props.failed
              ? t("overview.restrictedFailed")
              : undefined
        }
        testId="tile-restricted"
      />
      <StatTile
        label={t("overview.p99")}
        value={measured ? summary.latency_ms.p99.toFixed(1) : undefined}
        unit={t("overview.ms")}
        hint={
          measured
            ? t("overview.latencySamples", { n: number(summary.latency_samples) })
            : t("overview.noLatency")
        }
        testId="tile-p99"
      />
    </dl>
  );
}

function MarkerList(props: { markers: PlacedMarker[]; truncated: boolean }) {
  const { t, time, label } = useApp();
  if (props.markers.length === 0) {
    return (
      <p className="text-xs text-muted" data-testid="markers-empty">
        {t("traffic.markersEmpty")}
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-1">
      <h3 className="text-xs font-medium text-muted">{t("traffic.markers")}</h3>
      <ul className="flex flex-col gap-1 text-sm" aria-label={t("traffic.markers")} data-testid="marker-list">
        {props.markers.map((marker) => (
          <li
            key={`${marker.at}-${marker.kind}-${marker.label}`}
            className="flex flex-wrap items-baseline gap-x-2"
          >
            <span className="tabular text-xs text-muted">{time(marker.at)}</span>
            <span className="font-medium text-fg">{label("markerKind", marker.kind)}</span>
            <code className="text-xs">{marker.label}</code>
            {marker.restored ? (
              <span className="text-xs text-muted">
                {t("traffic.markerRestored", { label: marker.restored })}
              </span>
            ) : null}
          </li>
        ))}
      </ul>
      {props.truncated ? <p className="text-xs text-muted">{t("traffic.markersTruncated")}</p> : null}
    </div>
  );
}

function Chart(props: { view: TrafficSeries; markers: MarkerPage | undefined; markersFailed: boolean }) {
  const { t, label } = useApp();
  const router = useRouter();
  const chart = trafficChart(props.view);
  const placed = placeMarkers(chart.times, props.view.step_seconds, props.markers?.items ?? null);
  if (chart.total === 0) {
    return (
      <div className="flex flex-col gap-3">
        <EmptyState title={t("traffic.emptyTitle")} lead={t("traffic.emptyLead")} testId="traffic-empty" />
        {props.markers && (props.markers.items ?? []).length > 0 ? (
          <MarkerList markers={listMarkers(props.markers.items)} truncated={props.markers.truncated} />
        ) : null}
      </div>
    );
  }
  function select(index: number) {
    const from = chart.times[index];
    if (from === undefined) {
      return;
    }
    const to = new Date(new Date(from).getTime() + props.view.step_seconds * 1000).toISOString();
    router.push(`/app/events?${new URLSearchParams({ from, to }).toString()}`);
  }
  return (
    <div className="flex flex-col gap-3">
      <TimeSeries
        label={t("overview.traffic")}
        unit={t("traffic.unitRequests")}
        source={t("traffic.sourceLedger")}
        note={
          props.view.sampling_rate === 1
            ? t("traffic.unsampled")
            : t("traffic.sampled", { rate: props.view.sampling_rate })
        }
        times={chart.times}
        onSelect={select}
        markers={placed.map((marker) => ({
          index: marker.index,
          label: `${label("markerKind", marker.kind)} ${marker.label}`,
        }))}
        series={chart.series.map((item) => ({
          id: item.id,
          label: t(`traffic.outcome.${item.id}`),
          tone: TONES[item.id],
          values: item.values,
        }))}
      />
      {props.markersFailed ? (
        <p className="text-xs text-muted" data-testid="markers-failed">
          {t("traffic.markersFailed")}
        </p>
      ) : props.markers ? (
        <MarkerList markers={placed} truncated={props.markers.truncated} />
      ) : null}
    </div>
  );
}

function Latency(props: { stages: LatencyStage[] }) {
  const { t, number, label } = useApp();
  const figure = (row: LatencyRow, value: number) => (row.measured ? value.toFixed(2) : t("common.none"));
  const columns: Column<LatencyRow>[] = [
    { id: "stage", header: t("traffic.stage"), cell: (row) => label("latencyStage", row.stage) },
    { id: "p50", header: "p50", align: "end", cell: (row) => figure(row, row.p50) },
    { id: "p95", header: "p95", align: "end", cell: (row) => figure(row, row.p95) },
    { id: "p99", header: "p99", align: "end", cell: (row) => figure(row, row.p99) },
    { id: "samples", header: t("traffic.samples"), align: "end", cell: (row) => number(row.samples) },
    {
      id: "trend",
      header: t("traffic.trend"),
      cell: (row) =>
        row.trend.length > 1 ? (
          <Sparkline
            values={row.trend}
            label={t("traffic.trendLabel", { stage: label("latencyStage", row.stage) })}
          />
        ) : (
          t("common.none")
        ),
    },
  ];
  return (
    <DataTable
      label={t("traffic.latency")}
      columns={columns}
      rows={latencyRows(props.stages)}
      rowKey={(row) => row.stage}
      testId="latency-table"
    />
  );
}

function Reasons(props: { reasons: ReasonTotal[] }) {
  const { t } = useApp();
  if (props.reasons.length === 0) {
    return <p className="text-sm text-muted">{t("traffic.noReasons")}</p>;
  }
  return (
    <BarList
      label={t("overview.reasons")}
      items={props.reasons.map((reason) => ({
        id: reason.reason_code,
        label: reason.reason_code,
        value: reason.count,
        tone: "neutral" as const,
      }))}
    />
  );
}

function Recent(props: { events: SecurityEvent[] }) {
  const { t, time, label } = useApp();
  const columns: Column<SecurityEvent>[] = [
    {
      id: "at",
      header: t("events.time"),
      cell: (row) => (
        <TextLink href={`/app/events?${new URLSearchParams({ event: String(row.id) }).toString()}`}>
          <span className="tabular">{time(row.at)}</span>
        </TextLink>
      ),
    },
    {
      id: "action",
      header: t("events.action"),
      cell: (row) => (
        <StateBadge state={decisionState(row)}>
          {decisionState(row) === "observe" ? t("events.wouldBlock") : label("eventAction", row.action)}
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
  ];
  return (
    <DataTable
      label={t("overview.recent")}
      columns={columns}
      rows={props.events}
      rowKey={(row) => String(row.id)}
      testId="recent-events"
    />
  );
}

export function Overview() {
  const { t } = useApp();
  const { org, sites } = useSession();
  const { range, environment } = useWorkspace();
  const orgId = org?.organization_id ?? null;
  const key = orgId === null ? null : `${orgId}:${environment}:${range.preset}:${range.from}:${range.to}`;
  const scope = () => ({ ...rangeBounds(range, new Date()), environment: environment || undefined });
  const summary = useResource(
    key === null ? null : `traffic-summary:${key}`,
    (signal) => api.traffic.summary(scope(), signal),
    { live: true },
  );
  const series = useResource(
    key === null ? null : `traffic-series:${key}`,
    (signal) => api.traffic.series(scope(), signal),
    { live: true },
  );
  const reasons = useResource(
    key === null ? null : `traffic-reasons:${key}`,
    async (signal) => (await api.traffic.reasons(scope(), signal)) ?? [],
    { live: true },
  );
  const latency = useResource(
    key === null ? null : `traffic-latency:${key}`,
    async (signal) => (await api.traffic.latency(scope(), signal)) ?? [],
    { live: true },
  );
  const markers = useResource(
    key === null ? null : `traffic-markers:${key}`,
    (signal) => api.traffic.markers(scope(), signal),
    { live: true },
  );
  const restrictions = useResource(
    orgId === null ? null : `traffic-restrictions:${orgId}:${environment}:${range.preset}`,
    (signal) =>
      api.traffic.restrictions(
        { window: range.preset === "15m" ? "15m" : "1h", environment: environment || undefined },
        signal,
      ),
    { live: true },
  );
  const recent = useResource(
    orgId === null ? null : `recent:${orgId}:${environment}`,
    (signal) => api.events.list({ environment: environment || undefined, limit: 8 }, signal),
    { live: true },
  );

  return (
    <Screen
      crumb="nav.overview"
      title={t("overview.title")}
      lead={t("overview.lead")}
      actions={<LinkButton href="/app/events">{t("overview.openEvents")}</LinkButton>}
    >
      {sites !== undefined && sites.length === 0 ? (
        <EmptyState
          title={t("overview.setupTitle")}
          lead={t("overview.setupLead")}
          action={
            <LinkButton href="/app/onboarding" variant="primary" testId="overview-onboarding">
              {t("overview.setupAction")}
            </LinkButton>
          }
          testId="overview-setup"
        />
      ) : null}
      <ResourceView state={summary} rows={2}>
        {(data) => (
          <>
            <Provisional view={data} />
            <Tiles
              summary={data}
              restrictions={restrictions.data}
              failed={restrictions.error !== undefined}
            />
          </>
        )}
      </ResourceView>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <Card className="min-w-0">
          <h2 className="mb-4 text-[15px] leading-6 font-semibold text-fg">{t("overview.traffic")}</h2>
          <ResourceView state={series} rows={5}>
            {(data) => (
              <Chart view={data} markers={markers.data} markersFailed={markers.error !== undefined} />
            )}
          </ResourceView>
        </Card>
        <Card className="flex min-w-0 flex-col gap-5">
          {summary.data === undefined ? null : (
            <div data-testid="refusal-breakdown">
              <h2 className="mb-4 text-[15px] leading-6 font-semibold text-fg">{t("traffic.refusals")}</h2>
              <BarList
                label={t("traffic.refusals")}
                items={rejectionBreakdown(summary.data).map((part) => ({
                  id: part.id,
                  label: t(`traffic.rejection.${part.id}`),
                  value: part.value,
                  tone: part.id === "unavailable" ? ("review" as const) : ("block" as const),
                }))}
              />
            </div>
          )}
          <div>
            <h2 className="mb-3 text-[15px] leading-6 font-semibold text-fg">{t("overview.reasons")}</h2>
            <ResourceView state={reasons} rows={3}>
              {(data) => <Reasons reasons={data} />}
            </ResourceView>
          </div>
        </Card>
      </div>
      <section className="flex flex-col gap-3">
        <div>
          <h2 className="text-[15px] leading-6 font-semibold text-fg">{t("traffic.latency")}</h2>
          <p className="max-w-3xl text-sm text-muted">{t("traffic.latencyLead")}</p>
        </div>
        <ResourceView state={latency} rows={3}>
          {(data) => <Latency stages={data} />}
        </ResourceView>
      </section>
      <section className="flex flex-col gap-3">
        <h2 className="text-[15px] leading-6 font-semibold text-fg">{t("overview.recent")}</h2>
        <ResourceView
          state={recent}
          rows={4}
          isEmpty={(data) => (data.items ?? []).length === 0}
          empty={
            <EmptyState title={t("events.emptyTitle")} lead={t("events.emptyLead")} testId="recent-empty" />
          }
        >
          {(data) => <Recent events={data.items ?? []} />}
        </ResourceView>
      </section>
    </Screen>
  );
}
