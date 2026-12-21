"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { useInterval } from "@/components/hooks";
import { DataTable, StatTile, StateBadge } from "@/components/kit";
import type { Column, DecisionState } from "@/components/kit";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import { Badge, Button, Card, ErrorNotice, Notice, TextLink } from "@/components/ui";
import { ResourceView, useResource } from "@/components/workspace/context";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import { orderedItems } from "@/lib/api/sitetest";
import type { TestCounts, TestItem, TestOutcome, TestRun, TestView } from "@/lib/api/sitetest";
import { modelText } from "@/lib/views/protection-test";

const POLL = 2000;

const OUTCOME_STATE: Record<TestOutcome, DecisionState> = {
  attack_passed: "block",
  harmless_refused: "review",
  attack_observed: "observe",
  not_run: "neutral",
  attack_refused: "allow",
  harmless_passed: "allow",
};

const COUNT_TILES = [
  "harmless_passed",
  "harmless_refused",
  "attacks_refused",
  "attacks_passed",
  "attacks_observed",
  "not_run",
] as const satisfies readonly (keyof TestCounts)[];

function routeHref(route: string): string {
  return `/app/endpoints?${new URLSearchParams({ route }).toString()}`;
}

function Check(props: {
  id: string;
  done: boolean;
  optional?: boolean;
  text: string;
  href: string;
  link: string;
}) {
  const { t } = useApp();
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1" data-testid={`test-check-${props.id}`}>
      <Badge
        tone={props.done ? "ok" : props.optional ? "neutral" : "warn"}
        data={{ done: props.done ? "yes" : "no" }}
      >
        {props.done
          ? t("test.check.done")
          : props.optional
            ? t("test.check.optional")
            : t("test.check.missing")}
      </Badge>
      <span className="min-w-0 text-sm text-fg">{props.text}</span>
      <TextLink href={props.href} testId={`test-check-${props.id}-link`}>
        {props.link}
      </TextLink>
    </li>
  );
}

function Checklist(props: { view: TestView }) {
  const { t, label } = useApp();
  const { checklist } = props.view;
  const routes = checklist.published_routes;
  return (
    <Card testId="test-checklist" labelledBy="test-checklist-title">
      <h2 id="test-checklist-title" className="text-sm font-semibold text-fg">
        {t("test.check.title")}
      </h2>
      <ul className="mt-3 flex flex-col gap-2.5">
        <Check
          id="site"
          done={checklist.site_verified}
          text={checklist.site_verified ? t("test.check.siteDone") : t("test.check.siteMissing")}
          href="/app/onboarding"
          link={t("test.check.siteLink")}
        />
        <Check
          id="agent"
          done={checklist.agent_connected}
          text={checklist.agent_connected ? t("test.check.agentDone") : t("test.check.agentMissing")}
          href="/app/integrations"
          link={t("test.check.agentLink")}
        />
        <Check
          id="routes"
          done={routes > 0}
          text={
            routes > 0
              ? t("test.check.routesDone", { count: routes, version: checklist.policy_label })
              : t("test.check.routesMissing")
          }
          href="/app/endpoints"
          link={t("test.check.routesLink")}
        />
        <Check
          id="provider"
          optional
          done={checklist.provider === "ready"}
          text={label("testProvider", checklist.provider, "testProvider.unknown")}
          href="/app/ai"
          link={t("test.check.providerLink")}
        />
      </ul>
    </Card>
  );
}

function Skipped(props: { view: TestView }) {
  const { t, label } = useApp();
  const skipped = props.view.skipped ?? [];
  if (skipped.length === 0) {
    return null;
  }
  return (
    <Notice tone="info" title={t("test.skipped.title", { count: skipped.length })} testId="test-skipped">
      <ul className="mt-1 flex flex-col gap-1">
        {skipped.map((skip) => (
          <li key={skip.route} className="text-sm">
            <TextLink href={routeHref(skip.route)}>{skip.route}</TextLink>
            {` · ${label("testSkip", skip.reason, "testSkip.other")}`}
          </li>
        ))}
      </ul>
    </Notice>
  );
}

function Answer(props: { item: TestItem }) {
  const { t, label } = useApp();
  const { item } = props;
  if (item.outcome === "not_run") {
    return <span className="text-muted">{t("test.answer.none")}</span>;
  }
  const parts = [
    item.status > 0 ? t("test.answer.status", { status: item.status }) : t("test.answer.decided"),
    item.reason,
    item.error === "" ? "" : label("testItemError", item.error, "testItemError.other"),
  ].filter((part) => part !== "");
  return (
    <span className="tabular block">
      <span className="block">{parts.join(" · ")}</span>
      {item.forwarded && item.origin_status > 0 ? (
        <span className="block text-muted">{t("test.answer.origin", { status: item.origin_status })}</span>
      ) : null}
    </span>
  );
}

function Results(props: { run: TestRun }) {
  const { t, label, number, lang } = useApp();
  const { run } = props;
  const items = orderedItems(run.items ?? []);
  const judged = items.some((item) => item.model);
  const tiles = judged ? [...COUNT_TILES, "model_flagged" as const] : COUNT_TILES;
  const columns: Column<TestItem>[] = [
    {
      id: "outcome",
      header: t("test.col.outcome"),
      cell: (row) => (
        <StateBadge state={OUTCOME_STATE[row.outcome] ?? "neutral"}>
          {label("testOutcome", row.outcome, "testOutcome.not_run")}
        </StateBadge>
      ),
    },
    {
      id: "request",
      header: t("test.col.request"),
      mono: true,
      cell: (row) => (
        <span className="block max-w-[14rem] truncate" title={`${row.method} ${row.path}`}>
          {`${row.method} ${row.path}`}
        </span>
      ),
    },
    {
      id: "word",
      header: t("test.col.word"),
      cell: (row) => label("testFamily", row.family, "testFamily.other"),
    },
    {
      id: "field",
      header: t("test.col.field"),
      mono: true,
      cell: (row) => (row.field === "" ? "—" : row.field),
    },
    {
      id: "value",
      header: t("test.col.value"),
      mono: true,
      cell: (row) => (
        <span className="block max-w-[11rem] truncate" title={row.value}>
          {row.value === "" ? "—" : row.value}
        </span>
      ),
    },
    {
      id: "sent",
      header: t("test.col.sent"),
      cell: (row) =>
        row.forwarded ? t("test.sent.yes") : row.sent ? t("test.sent.stopped") : t("test.sent.no"),
    },
    { id: "answer", header: t("test.col.answer"), cell: (row) => <Answer item={row} /> },
    {
      id: "route",
      header: t("test.col.route"),
      cell: (row) => {
        const route = row.route === "" ? row.planned_route : row.route;
        return route === "" ? (
          <span className="text-muted">{t("test.route.none")}</span>
        ) : (
          <TextLink href={routeHref(route)} testId={`test-route-${row.n}`}>
            {route}
          </TextLink>
        );
      },
    },
  ];
  if (judged) {
    columns.splice(columns.length - 1, 0, {
      id: "model",
      header: t("test.col.model"),
      cell: (row) => (
        <span className="tabular whitespace-nowrap" data-testid={`test-model-${row.n}`}>
          {modelText(row.model, lang)}
        </span>
      ),
    });
  }
  return (
    <section className="flex flex-col gap-4" aria-labelledby="test-result-title" data-testid="test-result">
      <h2 id="test-result-title" className="text-sm font-semibold text-fg">
        {t("test.result.title")}
      </h2>
      {run.state === "failed" ? (
        <Notice tone="bad" title={t("test.failed.title")} live="alert" testId="test-failed">
          {label("testFailure", run.failure_code, "testFailure.other")}
        </Notice>
      ) : null}
      {run.state === "incomplete" ? (
        <Notice tone="warn" title={t("test.incomplete.title")} testId="test-incomplete">
          {t("test.incomplete.lead", { count: run.counts.not_run })}
        </Notice>
      ) : null}
      {run.state !== "failed" && run.counts.attacks_passed > 0 ? (
        <Notice
          tone="bad"
          title={t("test.passed.title", { count: run.counts.attacks_passed })}
          testId="test-passed"
        >
          {t("test.passed.lead")}
        </Notice>
      ) : null}
      {run.state !== "failed" && run.counts.attacks_observed > 0 ? (
        <Notice tone="warn" title={t("test.observed.title", { count: run.counts.attacks_observed })}>
          {t("test.observed.lead")}
        </Notice>
      ) : null}
      {run.state !== "failed" && !run.forwarding ? (
        <Notice tone="info" testId="test-not-forwarding">
          {t("test.notForwarding")}
        </Notice>
      ) : null}
      {run.model_decision === "skipped" ? <Notice tone="info">{t("test.modelSkipped")}</Notice> : null}
      <dl
        className={`grid grid-cols-2 divide-x divide-y divide-line rounded-lg border border-line bg-surface lg:divide-y-0 ${judged ? "lg:grid-cols-7" : "lg:grid-cols-6"}`}
        data-testid="test-counts"
      >
        {tiles.map((id) => (
          <StatTile
            key={id}
            label={t(`test.count.${id}`)}
            value={number(run.counts[id])}
            testId={`test-count-${id}`}
          />
        ))}
      </dl>
      <p className="tabular text-xs text-muted" data-testid="test-forwarded">
        {t("test.forwarded", {
          total: run.counts.total,
          forwarded: run.counts.forwarded,
          answered: run.counts.answered,
          list: run.list_version,
          version: run.policy_label,
        })}
      </p>
      {items.length === 0 ? null : (
        <DataTable
          label={t("test.result.table")}
          columns={columns}
          rows={items}
          rowKey={(row) => String(row.n)}
          testId="test-items"
        />
      )}
    </section>
  );
}

function Runner(props: { site: string; view: TestView; reload: () => void }) {
  const { t, time } = useApp();
  const { view } = props;
  const [started, setStarted] = useState<TestRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const run = started ?? view.latest;
  const running = run?.state === "running";
  const ready =
    view.checklist.site_verified &&
    view.checklist.agent_connected &&
    view.checklist.published_routes > 0 &&
    view.planned > 0;

  useInterval(running && run !== null, POLL, () => {
    if (run === null) {
      return;
    }
    api.protection
      .run(props.site, run.id)
      .then((next) => {
        setStarted(next);
        if (next.state !== "running") {
          props.reload();
        }
      })
      .catch((failure: unknown) => setError(failure));
  });

  async function start() {
    setBusy(true);
    setError(undefined);
    try {
      setStarted(await api.protection.start(props.site));
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Card testId="test-run">
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
          <div className="flex min-w-0 flex-1 basis-80 flex-col gap-1.5">
            <h2 className="text-sm font-semibold text-fg">{t("test.run.title")}</h2>
            <p className="text-sm text-muted" data-testid="test-plan">
              {t("test.run.lead", { count: view.planned, host: view.hostname })}
            </p>
            <p className="text-xs text-muted" data-testid="test-model-hint">
              {t("test.run.model")}
            </p>
          </div>
          <Button
            variant="primary"
            onClick={start}
            disabled={!view.can_run || !ready || running || busy}
            data-testid="test-start"
          >
            {running ? t("test.run.running") : t("test.run.start")}
          </Button>
        </div>
        {view.can_run ? null : <p className="mt-3 text-sm text-muted">{t("test.run.noPermission")}</p>}
        {view.can_run && !ready ? (
          <p className="mt-3 text-sm text-muted" data-testid="test-not-ready">
            {view.checklist.published_routes > 0 && view.planned === 0
              ? t("test.run.noTestable")
              : t("test.run.notReady")}
          </p>
        ) : null}
        {error === undefined ? null : (
          <div className="mt-3">
            <ErrorNotice error={error} testId="test-error" />
          </div>
        )}
      </Card>
      {running && run !== null ? (
        <Notice tone="info" title={t("test.progress.title")} live="status" testId="test-progress">
          {t("test.progress.lead", { count: run.counts.total, until: time(run.expires_at) })}
        </Notice>
      ) : null}
      {run !== null && !running ? (
        <>
          <p className="tabular text-xs text-muted" data-testid="test-finished-at">
            {t("test.result.when", { at: time(run.finished_at ?? run.created_at) })}
          </p>
          <Results run={run} />
        </>
      ) : null}
    </>
  );
}

export function ProtectionTest() {
  const { t } = useApp();
  const { site } = useSession();
  const siteId = site?.site.id ?? null;
  const state = useResource(siteId === null ? null : `protection-test:${siteId}`, (signal) =>
    api.protection.view(siteId ?? "", signal),
  );
  return (
    <Screen crumb="nav.protectionTest" title={t("test.title")} lead={t("test.lead")}>
      <SitePicker />
      {siteId === null ? null : (
        <ResourceView state={state} rows={4}>
          {(view: TestView) => (
            <>
              <Checklist view={view} />
              <Skipped view={view} />
              <Runner key={view.site_id} site={siteId} view={view} reload={state.reload} />
            </>
          )}
        </ResourceView>
      )}
    </Screen>
  );
}
