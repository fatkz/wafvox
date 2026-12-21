"use client";

import { useApp } from "@/components/app";
import { DataTable, EmptyState, Pagination, StatTile, StateBadge } from "@/components/kit";
import type { Column, DecisionState } from "@/components/kit";
import { useSession } from "@/components/session";
import { Notice, SelectField, TextLink } from "@/components/ui";
import {
  ResourceView,
  useCursor,
  useResource,
  useUrlFilters,
  useWorkspace,
} from "@/components/workspace/context";
import { api } from "@/lib/api/browser";
import type { Comparison, MissedItem, ModelComparison } from "@/lib/api/insight";
import type { FilterSchema } from "@/lib/filters";
import { rangeBounds } from "@/lib/range";
import { matrix, scoreText, share } from "@/lib/views/quality";
import type { MatrixRow } from "@/lib/views/quality";

const QUALITY_FILTERS = {
  quality_site: { kind: "text", pattern: /^[0-9a-f-]{36}$/, max: 36 },
  missed_after: { kind: "text", pattern: /^[A-Za-z0-9._~-]+$/, max: 80 },
} as const satisfies FilterSchema;

const PAGE = 50;
const AGREEMENT: Record<string, DecisionState> = {
  agreed: "allow",
  disagreed: "review",
  inconclusive: "neutral",
};

function Figures(props: { view: Comparison }) {
  const { t, number } = useApp();
  const { view } = props;
  const percent = (part: number) => {
    const value = share(part, view.reviewed);
    return value === null ? undefined : t("quality.ofReviewed", { percent: value });
  };
  return (
    <dl
      className="grid grid-cols-2 divide-x divide-y divide-line rounded-lg border border-line bg-surface lg:grid-cols-4"
      data-testid="quality-figures"
    >
      <StatTile
        label={t("quality.reviewed")}
        value={number(view.reviewed)}
        hint={t("quality.ofSamples", { n: number(view.samples) })}
        testId="quality-reviewed"
      />
      <StatTile
        label={t("quality.agreed")}
        value={number(view.agreed)}
        hint={percent(view.agreed)}
        testId="quality-agreed"
      />
      <StatTile
        label={t("quality.disagreed")}
        value={number(view.disagreed)}
        hint={percent(view.disagreed)}
        testId="quality-disagreed"
      />
      <StatTile
        label={t("quality.inconclusive")}
        value={number(view.inconclusive)}
        hint={percent(view.inconclusive)}
        testId="quality-inconclusive"
      />
      <StatTile
        label={t("quality.missed")}
        value={number(view.missed)}
        hint={t("quality.missedHint")}
        testId="quality-missed"
      />
      <StatTile
        label={t("quality.possibleFalse")}
        value={number(view.possible_false_rejections)}
        hint={t("quality.possibleFalseHint")}
        testId="quality-possible-false"
      />
      <StatTile
        label={t("quality.pending")}
        value={number(view.pending)}
        hint={t("quality.notReviewed", {
          failed: number(view.failed),
          skipped: number(view.skipped),
          expired: number(view.expired),
        })}
        testId="quality-pending"
      />
      <StatTile
        label={t("ai.spent")}
        value={view.spend.cost}
        unit="USD"
        hint={t("quality.tokens", {
          input: number(view.spend.input_tokens),
          output: number(view.spend.output_tokens),
        })}
        testId="quality-spend"
      />
    </dl>
  );
}

function Matrix(props: { view: Comparison }) {
  const { t, number, label } = useApp();
  const rows = matrix(props.view.cells);
  const verdicts = rows[0]?.cells.map((cell) => cell.verdict) ?? [];
  const columns: Column<MatrixRow>[] = [
    {
      id: "local",
      header: t("quality.localDecision"),
      cell: (row) => <span className="font-medium">{label("eventAction", row.local_action)}</span>,
    },
    ...verdicts.map((verdict, index): Column<MatrixRow> => ({
      id: verdict,
      header: label("qualityVerdict", verdict),
      cell: (row) => {
        const cell = row.cells[index];
        if (!cell || cell.count === 0) {
          return "0";
        }
        return (
          <span className="flex flex-wrap items-center gap-2">
            <span className="tabular font-medium">{number(cell.count)}</span>
            <StateBadge state={AGREEMENT[cell.agreement] ?? "neutral"}>
              {label("qualityAgreement", cell.agreement)}
            </StateBadge>
          </span>
        );
      },
    })),
  ];
  return (
    <DataTable
      label={t("quality.matrix")}
      columns={columns}
      rows={rows}
      rowKey={(row) => row.local_action}
      testId="quality-matrix"
    />
  );
}

function Models(props: { models: ModelComparison[] }) {
  const { t, number } = useApp();
  const columns: Column<ModelComparison>[] = [
    { id: "provider", header: t("ai.provider"), cell: (row) => row.provider },
    { id: "model", header: t("ai.model"), mono: true, cell: (row) => row.model },
    { id: "reviewed", header: t("quality.reviewed"), align: "end", cell: (row) => number(row.reviewed) },
    { id: "agreed", header: t("quality.agreed"), align: "end", cell: (row) => number(row.agreed) },
    { id: "disagreed", header: t("quality.disagreed"), align: "end", cell: (row) => number(row.disagreed) },
    { id: "missed", header: t("quality.missed"), align: "end", cell: (row) => number(row.missed) },
    {
      id: "false",
      header: t("quality.possibleFalse"),
      align: "end",
      cell: (row) => number(row.possible_false_rejections),
    },
    { id: "cost", header: t("ai.spent"), align: "end", cell: (row) => `${row.cost} USD` },
  ];
  return (
    <DataTable
      label={t("quality.models")}
      columns={columns}
      rows={props.models}
      rowKey={(row) => `${row.provider}:${row.model}`}
      testId="quality-models"
    />
  );
}

function Missed(props: { site: string; after: string; onAfter: (after: string) => void }) {
  const { t, time } = useApp();
  const { range } = useWorkspace();
  const cursor = useCursor(props.after, props.onAfter);
  const state = useResource(
    `ai-missed:${range.preset}:${range.from}:${range.to}:${props.site}:${props.after}`,
    (signal) =>
      api.ai.missed(
        {
          ...rangeBounds(range, new Date()),
          site: props.site || undefined,
          limit: PAGE,
          after: props.after || undefined,
        },
        signal,
      ),
  );
  const columns: Column<MissedItem>[] = [
    { id: "at", header: t("events.time"), cell: (row) => <span className="tabular">{time(row.at)}</span> },
    {
      id: "route",
      header: t("events.route"),
      cell: (row) => (
        <span className="flex flex-col">
          <TextLink href={`/app/endpoints?${new URLSearchParams({ route: row.route_id }).toString()}`}>
            {row.route_id}
          </TextLink>
          <code className="text-xs text-muted">{`${row.method} ${row.route}`}</code>
        </span>
      ),
    },
    {
      id: "field",
      header: t("events.field"),
      mono: true,
      cell: (row) => `${row.field.location}.${row.field.name} (${row.field.type})`,
    },
    {
      id: "score",
      header: t("ai.score"),
      align: "end",
      cell: (row) => (
        <span className="tabular" data-testid="missed-score">
          {scoreText(row.score)}
        </span>
      ),
    },
    {
      id: "excerpt",
      header: t("quality.excerpt"),
      cell: (row) => (
        <span className="flex flex-col gap-0.5">
          <code className="text-xs break-all">{row.excerpt}</code>
          {row.redactions > 0 ? (
            <span className="text-xs text-muted">{t("quality.redactions", { n: row.redactions })}</span>
          ) : null}
        </span>
      ),
    },
    { id: "model", header: t("ai.model"), mono: true, cell: (row) => row.model },
    {
      id: "recommendation",
      header: t("nav.recommendations"),
      cell: (row) =>
        row.recommendation_id ? (
          <TextLink href="/app/ai/recommendations" testId="missed-recommendation">
            {t("quality.openRecommendation")}
          </TextLink>
        ) : (
          t("common.none")
        ),
    },
  ];
  return (
    <ResourceView
      state={state}
      rows={4}
      isEmpty={(data) => (data.items ?? []).length === 0}
      empty={
        <EmptyState
          title={t("quality.missedEmpty")}
          lead={t("quality.missedEmptyLead")}
          testId="missed-empty"
        />
      }
    >
      {(data) => (
        <>
          <p className="max-w-3xl text-xs text-muted">
            {t("quality.missedLead", { from: data.contradicts_from.toFixed(2) })}
          </p>
          <DataTable
            label={t("quality.missedTitle")}
            columns={columns}
            rows={data.items ?? []}
            rowKey={(row) => row.id}
            testId="missed-table"
          />
          <Pagination
            label={t("quality.missedPages")}
            summary={t("events.count", { n: (data.items ?? []).length })}
            onPrevious={cursor.previous}
            onNext={cursor.next(data.next)}
          />
        </>
      )}
    </ResourceView>
  );
}

export function Quality() {
  const { t } = useApp();
  const { sites } = useSession();
  const { range } = useWorkspace();
  const [filters, setFilters] = useUrlFilters(QUALITY_FILTERS);
  const site = filters.quality_site;
  const state = useResource(`ai-comparison:${range.preset}:${range.from}:${range.to}:${site}`, (signal) =>
    api.ai.comparison({ ...rangeBounds(range, new Date()), site: site || undefined }, signal),
  );
  return (
    <section className="flex flex-col gap-4" data-testid="quality">
      <h2 className="text-sm font-semibold text-fg">{t("ai.qualityTitle")}</h2>
      <p className="max-w-3xl text-sm text-muted">{t("quality.lead")}</p>
      <div className="w-72 max-w-full">
        <SelectField
          label={t("site.label")}
          hint={t("quality.rangeHint")}
          value={site}
          onChange={(event) => setFilters({ quality_site: event.target.value, missed_after: "" })}
          testId="quality-site"
        >
          <option value="">{t("quality.allSites")}</option>
          {(sites ?? []).map((item) => (
            <option key={item.site.id} value={item.site.id}>
              {item.site.hostname}
            </option>
          ))}
        </SelectField>
      </div>
      <ResourceView state={state} rows={4}>
        {(view) => (
          <>
            <Notice tone="info" title={t("quality.noteTitle")} testId="quality-note">
              {view.note}
            </Notice>
            {view.truncated ? (
              <Notice tone="warn" testId="quality-truncated">
                {t("quality.truncated")}
              </Notice>
            ) : null}
            {view.samples === 0 ? (
              <EmptyState
                title={t("quality.emptyTitle")}
                lead={t("quality.emptyLead")}
                testId="quality-empty"
              />
            ) : (
              <>
                <Figures view={view} />
                <p className="max-w-3xl text-xs text-muted" data-testid="quality-bounds">
                  {t("quality.bounds", {
                    plausible: view.bounds.plausible_at_most.toFixed(2),
                    contradicts: view.bounds.contradicts_from.toFixed(2),
                  })}
                </p>
                <Matrix view={view} />
                {(view.models ?? []).length > 0 ? <Models models={view.models ?? []} /> : null}
              </>
            )}
          </>
        )}
      </ResourceView>
      <h3 className="text-sm font-semibold text-fg">{t("quality.missedTitle")}</h3>
      <Missed
        key={`${site}:${range.preset}:${range.from}:${range.to}`}
        site={site}
        after={filters.missed_after}
        onAfter={(after) => setFilters({ missed_after: after })}
      />
    </section>
  );
}
