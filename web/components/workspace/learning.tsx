"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { useSession } from "@/components/session";
import { Button, ErrorNotice, Notice, TextLink } from "@/components/ui";
import { api } from "@/lib/api/browser";
import { can } from "@/lib/permissions";
import { switchLearning } from "@/lib/views/first-run";
import type { LearningResult, PublishedMode } from "@/lib/views/first-run";

function useLearningSwitch(site: string, onChanged: () => void) {
  const { t } = useApp();
  const [busy, setBusy] = useState<"" | "on" | "off">("");
  const [result, setResult] = useState<LearningResult | null>(null);
  async function run(value: boolean) {
    setBusy(value ? "on" : "off");
    const outcome = await switchLearning(
      api.policy,
      site,
      value,
      t(value ? "learning.noteOn" : "learning.noteOff"),
    );
    setResult(outcome);
    setBusy("");
    if (outcome.saved) {
      onChanged();
    }
  }
  return { busy, result, run };
}

function Outcome(props: { result: LearningResult | null }) {
  const { t } = useApp();
  if (props.result === null) {
    return null;
  }
  if (props.result.published) {
    return (
      <Notice tone="ok" live="status" testId="learning-published">
        {t("learning.published")}
      </Notice>
    );
  }
  return (
    <div className="flex flex-col gap-2" data-testid="learning-unpublished">
      {props.result.saved ? (
        <Notice tone="warn" live="status">
          {t("learning.savedOnly")}{" "}
          <TextLink href="/app/endpoints?view=versions">{t("learning.versions")}</TextLink>
        </Notice>
      ) : null}
      <ErrorNotice error={props.result.problem} testId="learning-error" />
    </div>
  );
}

export function LearningState(props: { site: string; learning: boolean; onChanged: () => void }) {
  const { t } = useApp();
  const { org } = useSession();
  const { busy, result, run } = useLearningSwitch(props.site, props.onChanged);
  if (!props.learning && result === null) {
    return null;
  }
  return (
    <div
      className="flex flex-col gap-2"
      data-testid="learning-state"
      data-learning={props.learning ? "on" : "off"}
    >
      {props.learning ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-line bg-surface px-3 py-2 text-sm text-fg">
          <span>{t("learning.on")}</span>
          <span className="flex flex-wrap items-center gap-3">
            <TextLink href="/app/onboarding" testId="learning-suggestions">
              {t("learning.suggestions")}
            </TextLink>
            {can(org, "policy.publish") ? (
              <Button busy={busy === "off"} onClick={() => void run(false)} data-testid="learning-off">
                {t("learning.switchOff")}
              </Button>
            ) : null}
          </span>
        </div>
      ) : null}
      <Outcome result={result} />
    </div>
  );
}

export function LearningChoice(props: {
  site: string;
  learning: boolean;
  published: PublishedMode;
  routes: number;
  onChanged: () => void;
}) {
  const { t } = useApp();
  const { org } = useSession();
  const { busy, result, run } = useLearningSwitch(props.site, props.onChanged);
  const allowed = can(org, "policy.publish");
  const mode = props.published;
  return (
    <div
      className="flex flex-col gap-3"
      data-testid="learning-choice"
      data-learning={props.learning ? "on" : "off"}
      data-published={mode}
    >
      <p className="text-sm text-fg" data-testid="mode-state">
        {mode === "none" ? t("learning.none") : mode === "learning" ? t("learning.on") : t("learning.off")}
      </p>
      {allowed ? (
        <div className="flex flex-wrap gap-2">
          <Button
            variant={mode === "learning" ? "secondary" : "primary"}
            busy={busy === "on"}
            disabled={mode === "learning"}
            onClick={() => void run(true)}
            data-testid="mode-learn"
          >
            {t("learning.analyse")}
          </Button>
          <Button
            busy={busy === "off"}
            disabled={mode === "protect" || props.routes === 0}
            onClick={() => void run(false)}
            data-testid="mode-protect"
          >
            {t("learning.protect")}
          </Button>
        </div>
      ) : (
        <p className="text-sm text-muted" data-testid="mode-role">
          {t("learning.role")}
        </p>
      )}
      {allowed && props.routes === 0 && mode !== "protect" ? (
        <p className="text-xs text-muted" data-testid="mode-protect-hint">
          {t("learning.protectNeedsRoute")}
        </p>
      ) : null}
      <Outcome result={result} />
    </div>
  );
}
