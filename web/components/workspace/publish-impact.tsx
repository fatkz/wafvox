"use client";

import { useApp } from "@/components/app";
import { StateBadge } from "@/components/kit";
import type { DecisionState } from "@/components/kit";
import { ResourceView, useResource } from "@/components/workspace/context";
import { Card, Fact, Facts, Notice } from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { ImpactReport } from "@/lib/api/types";
import { impactSummary } from "@/lib/views/impact";
import type { ImpactSummary } from "@/lib/views/impact";

function tone(summary: ImpactSummary): "info" | "ok" | "bad" {
  if (summary.changed === 0 && summary.evaluated > 0) return "ok";
  if (summary.changed > 0) return "bad";
  return "info";
}

function Badge(props: { state: DecisionState; children: React.ReactNode }) {
  return <StateBadge state={props.state}>{props.children}</StateBadge>;
}

function ImpactBody(props: { report: ImpactReport }) {
  const { t } = useApp();
  const summary = impactSummary(props.report);

  if (summary.state === "no_baseline") {
    return <p className="text-sm text-muted">{t("impact.noBaseline")}</p>;
  }
  if (summary.state === "no_candidate") {
    return <p className="text-sm text-muted">{t("impact.noCandidate")}</p>;
  }

  return (
    <>
      <Facts>
        <Fact label={t("impact.changed")} testId="impact-changed">
          <Badge state={summary.changed > 0 ? "review" : "allow"}>{summary.changed}</Badge>
        </Fact>
        <Fact label={t("impact.allowedToRefused")} testId="impact-a2r">
          {summary.allowedToRefused}
        </Fact>
        <Fact label={t("impact.refusedToAllowed")} testId="impact-r2a">
          {summary.refusedToAllowed}
        </Fact>
        {summary.observedOnly > 0 ? (
          <Fact label={t("impact.observedOnly")} testId="impact-observed">
            {summary.observedOnly}
          </Fact>
        ) : null}
      </Facts>

      <Facts>
        <Fact label={t("impact.reliable")} testId="impact-reliable">
          {summary.reliable}
        </Fact>
        <Fact label={t("impact.masked")} testId="impact-masked">
          {summary.masked}
        </Fact>
        <Fact label={t("impact.evaluated")} testId="impact-evaluated">
          {summary.evaluated}
        </Fact>
      </Facts>

      <Facts>
        <Fact label={t("impact.sessions")} testId="impact-sessions">
          {summary.sessionsAffected}
        </Fact>
        <Fact label={t("impact.tasks")} testId="impact-tasks">
          <Badge state={summary.temporaryTasks > 0 ? "review" : "neutral"}>{summary.temporaryTasks}</Badge>
        </Fact>
      </Facts>

      {summary.partial ? (
        <p className="text-xs text-muted" data-testid="impact-partial">
          {t("impact.partial")}
        </p>
      ) : null}
    </>
  );
}

export function PublishImpact(props: { site: string }) {
  const { t } = useApp();
  const resource = useResource(`impact:${props.site}`, (signal) =>
    api.policy.impact(props.site, undefined, signal),
  );
  return (
    <Card testId="publish-impact">
      <h2 className="mb-3 text-sm font-semibold text-fg">{t("impact.title")}</h2>
      <ResourceView state={resource} rows={3}>
        {(data) => (
          <Notice tone={tone(impactSummary(data))} testId="impact-notice">
            <ImpactBody report={data} />
          </Notice>
        )}
      </ResourceView>
    </Card>
  );
}
