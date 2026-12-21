"use client";

import { useId } from "react";
import { useApp } from "@/components/app";
import { Badge, CodeBlock } from "@/components/ui";
import type { Tone } from "@/components/ui";
import { bodyText, headerLines } from "@/lib/api/mask";
import type { Restriction, Step } from "@/lib/api/types";

export const RESTRICTIONS = "/panel/restrictions";

const RESTRICTION_TONES: Record<string, Tone> = {
  requested: "info",
  active: "ok",
  partial: "warn",
  revoking: "info",
  revoked: "neutral",
  expired: "neutral",
  failed: "bad",
};

const TARGET_TONES: Record<string, Tone> = {
  pending: "neutral",
  submitted: "info",
  confirmed: "ok",
  revoking: "info",
  revoked: "neutral",
  expired: "neutral",
  failed: "bad",
};

const EVIDENCE_TONES: Record<string, Tone> = {
  none: "neutral",
  accepted: "info",
  feed_published: "info",
  membership_checked: "ok",
  enforcement_checked: "ok",
  removal_checked: "neutral",
};

export function RestrictionStateBadge(props: { state: string; live?: boolean }) {
  const { t, label } = useApp();
  const badge = (
    <Badge
      tone={RESTRICTION_TONES[props.state] ?? "neutral"}
      testId="restriction-state"
      data={{ state: props.state }}
    >
      {label("restrictionState", props.state)}
    </Badge>
  );
  if (!props.live) {
    return badge;
  }
  return (
    <span role="status" aria-label={t("restriction.stateLabel")}>
      {badge}
    </span>
  );
}

export function TargetStateBadge(props: { state: string }) {
  const { label } = useApp();
  return (
    <Badge tone={TARGET_TONES[props.state] ?? "neutral"} testId="target-state" data={{ state: props.state }}>
      {label("targetState", props.state)}
    </Badge>
  );
}

export function EvidenceBadge(props: { level: string }) {
  const { label } = useApp();
  return (
    <span className="flex flex-col items-start gap-1">
      <Badge
        tone={EVIDENCE_TONES[props.level] ?? "neutral"}
        testId="target-evidence"
        data={{ evidence: props.level }}
      >
        {label("evidence", props.level)}
      </Badge>
      <span className="text-xs text-muted">{label("evidenceHint", props.level)}</span>
    </span>
  );
}

export function SummaryChips(props: { summary: Restriction["summary"] }) {
  const { t } = useApp();
  const { summary } = props;
  return (
    <ul className="flex flex-wrap gap-2" aria-label={t("restriction.summary")} data-testid="summary">
      <li>
        <Badge tone="ok" testId="summary-confirmed" data={{ count: summary.confirmed }}>
          {t("summary.confirmed", { n: summary.confirmed, total: summary.targets })}
        </Badge>
      </li>
      <li>
        <Badge tone="info" testId="summary-pending" data={{ count: summary.pending }}>
          {t("summary.pending", { n: summary.pending })}
        </Badge>
      </li>
      <li>
        <Badge
          tone={summary.failed > 0 ? "bad" : "neutral"}
          testId="summary-failed"
          data={{ count: summary.failed }}
        >
          {t("summary.failed", { n: summary.failed })}
        </Badge>
      </li>
      <li>
        <Badge
          tone={summary.overdue > 0 ? "warn" : "neutral"}
          testId="summary-overdue"
          data={{ count: summary.overdue }}
        >
          {t("summary.overdue", { n: summary.overdue })}
        </Badge>
      </li>
    </ul>
  );
}

export function StepList(props: { steps: Step[]; title: string; empty: string; testId: string }) {
  const { t } = useApp();
  const titleId = useId();
  return (
    <div className="flex flex-col gap-2" data-testid={props.testId}>
      <h4 id={titleId} className="text-sm font-semibold text-fg">
        {props.title}
      </h4>
      {props.steps.length === 0 ? (
        <p className="text-sm text-muted">{props.empty}</p>
      ) : (
        <ol className="flex flex-col gap-3" aria-labelledby={titleId}>
          {props.steps.map((step, index) => {
            const headers = headerLines(step.headers);
            const body = bodyText(step.body);
            return (
              <li key={index} className="rounded-md border border-line p-3" data-testid="step">
                <p className="flex flex-wrap items-center gap-2 text-sm">
                  <Badge tone="neutral">{step.operation}</Badge>
                  <code className="font-mono text-xs font-semibold text-fg">{step.method}</code>
                  <code className="font-mono text-xs break-all text-fg" data-testid="step-url">
                    {step.url}
                  </code>
                </p>
                {headers.length > 0 ? (
                  <dl
                    className="mt-2 grid gap-x-3 gap-y-1 text-xs sm:grid-cols-[auto_1fr]"
                    data-testid="step-headers"
                  >
                    {headers.map((line) => (
                      <div key={line.name} className="contents">
                        <dt className="font-mono text-muted">{line.name}</dt>
                        <dd
                          className="font-mono break-all text-fg"
                          data-forced={line.forced ? "true" : undefined}
                        >
                          {line.forced ? t("preview.maskedValue") : line.value}
                          {line.forced ? (
                            <span className="ml-2 font-sans text-muted">({t("preview.forcedMask")})</span>
                          ) : null}
                        </dd>
                      </div>
                    ))}
                  </dl>
                ) : null}
                {body !== "" ? (
                  <div className="mt-2">
                    <CodeBlock label={t("preview.body", { n: index + 1 })}>{body}</CodeBlock>
                  </div>
                ) : null}
                {step.note ? <p className="mt-2 text-xs text-muted">{step.note}</p> : null}
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}
