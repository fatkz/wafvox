"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import type { Translate } from "@/components/app";
import { Icon, StateBadge } from "@/components/kit";
import { Button, cx } from "@/components/ui";
import { EXAMPLE_ROUTE, SCENARIOS, evaluate, requestLine, scenarioById } from "@/lib/simulation";
import type { ExampleField, ScenarioId } from "@/lib/simulation";

function fieldRule(field: ExampleField, t: Translate): string {
  const parts: string[] = [
    t(`demo.type.${field.type}`),
    field.required ? t("demo.rule.required") : t("demo.rule.optional"),
  ];
  if (field.minLength !== undefined && field.maxLength !== undefined) {
    parts.push(t("demo.rule.length", { min: field.minLength, max: field.maxLength }));
  }
  if (field.minimum !== undefined && field.maximum !== undefined) {
    parts.push(t("demo.rule.range", { min: field.minimum, max: field.maximum }));
  }
  if (field.deny?.includes("html_tag")) {
    parts.push(t("demo.rule.noHtml"));
  }
  return parts.join(" · ");
}

export function Demo() {
  const { t } = useApp();
  const [selected, setSelected] = useState<ScenarioId>("product-search");
  const [run, setRun] = useState(1);
  const scenario = scenarioById(selected);
  const verdict = evaluate(EXAMPLE_ROUTE, scenario);
  const blocked = verdict.action === "block";
  const observed = verdict.mode === "observe" && verdict.wouldAction === "block";
  return (
    <section
      id="demo"
      aria-labelledby="demo-title"
      className="rounded-xl border border-line bg-surface shadow-sm"
      data-testid="demo"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3 sm:px-5">
        <h2 id="demo-title" className="text-sm font-semibold text-fg">
          {t("demo.title")}
        </h2>
        <StateBadge state="info" testId="demo-example-label">
          {t("demo.exampleLabel")}
        </StateBadge>
      </div>
      <div
        role="group"
        aria-label={t("demo.scenarios")}
        className="flex flex-wrap gap-2 border-b border-line px-4 py-3 sm:px-5"
      >
        {SCENARIOS.map((item) => (
          <button
            key={item.id}
            type="button"
            aria-pressed={selected === item.id}
            onClick={() => {
              setSelected(item.id);
              setRun(1);
            }}
            className={cx(
              "min-h-10 rounded-md border px-3 text-sm font-medium transition-colors",
              selected === item.id
                ? "border-accent bg-accent-soft text-fg"
                : "border-line-strong bg-surface text-fg hover:bg-raised",
            )}
            data-testid={`demo-scenario-${item.id}`}
          >
            {t(`demo.scenario.${item.id}`)}
          </button>
        ))}
      </div>
      <div className="grid md:grid-cols-2">
        <div className="flex min-w-0 flex-col gap-4 border-b border-line p-4 sm:p-5 md:border-r md:border-b-0">
          <div>
            <p className="text-xs font-medium text-muted">{t("demo.endpoint")}</p>
            <p className="mt-1 font-mono text-sm font-medium text-fg" data-testid="demo-endpoint">
              {`${EXAMPLE_ROUTE.method} ${EXAMPLE_ROUTE.path}`}
            </p>
          </div>
          <div>
            <p className="text-xs font-medium text-muted">{t("demo.fieldRules")}</p>
            <dl className="mt-1 flex flex-col">
              {EXAMPLE_ROUTE.fields.map((field) => (
                <div
                  key={field.name}
                  className="flex flex-wrap items-baseline gap-x-3 border-b border-line py-1.5 last:border-b-0"
                >
                  <dt className="font-mono text-sm font-medium text-fg">{field.name}</dt>
                  <dd className="text-xs text-muted">{fieldRule(field, t)}</dd>
                </div>
              ))}
            </dl>
          </div>
          <div>
            <p className="text-xs font-medium text-muted">{t("demo.request")}</p>
            <p
              className="mt-1 rounded-md border border-line bg-raised px-3 py-2 font-mono text-xs break-all text-fg"
              data-testid="demo-request"
            >
              {requestLine(EXAMPLE_ROUTE, scenario)}
            </p>
            <p className="mt-1 text-xs text-muted">
              {t("demo.mode")}: {t(`routeMode.${scenario.mode}`)}
            </p>
          </div>
        </div>
        <div
          key={`${selected}-${run}`}
          className="fade-in flex min-w-0 flex-col gap-4 p-4 sm:p-5"
          aria-live="polite"
          data-testid="demo-result"
          data-run={run}
        >
          <div className="flex flex-wrap items-center gap-2">
            <StateBadge state={blocked ? "block" : observed ? "observe" : "allow"} testId="demo-decision">
              {blocked
                ? t("demo.decision.block")
                : observed
                  ? t("demo.decision.observe")
                  : t("demo.decision.allow")}
            </StateBadge>
            <span className="tabular font-mono text-xs text-muted" data-testid="demo-status">
              HTTP {verdict.status}
            </span>
          </div>
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
            <dt className="text-muted">{t("demo.policy")}</dt>
            <dd className="font-mono text-xs text-fg" data-testid="demo-policy">
              {verdict.policy}
            </dd>
            <dt className="text-muted">{t("demo.rule")}</dt>
            <dd className="font-mono text-xs text-fg">{verdict.ruleId || t("common.none")}</dd>
            <dt className="text-muted">{t("demo.field")}</dt>
            <dd className="font-mono text-xs text-fg">{verdict.field || t("common.none")}</dd>
            <dt className="text-muted">{t("demo.reasonCode")}</dt>
            <dd className="font-mono text-xs text-fg" data-testid="demo-reason-code">
              {verdict.reason === "NONE" ? t("common.none") : verdict.reason}
            </dd>
            <dt className="text-muted">{t("demo.origin")}</dt>
            <dd className="text-fg">
              {verdict.reachedOrigin ? t("demo.originReached") : t("demo.originSkipped")}
            </dd>
          </dl>
          <p className="text-sm text-fg" data-testid="demo-reason">
            {t(`demo.reason.${selected}`)}
          </p>
          <div className="mt-auto flex flex-wrap items-center gap-3">
            <Button onClick={() => setRun(run + 1)} data-testid="demo-retry">
              <Icon name="refresh" />
              {t("demo.retry")}
            </Button>
            <span className="tabular text-xs text-muted" data-testid="demo-run">
              {t("demo.run", { n: run })}
            </span>
          </div>
        </div>
      </div>
      <p className="border-t border-line px-4 py-3 text-xs text-muted sm:px-5" data-testid="demo-note">
        {t("demo.note")}
      </p>
    </section>
  );
}
