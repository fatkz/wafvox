"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { Checkbox } from "@/components/kit";
import { useToast } from "@/components/toast";
import { Button, ErrorNotice, FieldAction, FieldRow, Notice, TextField } from "@/components/ui";
import { useResource } from "@/components/workspace/context";
import { api } from "@/lib/api/browser";
import type { AiSettings, AiTestResult } from "@/lib/api/types";
import { capValid, startCandidate, startUpdate } from "@/lib/views/provider-start";

export function ProviderStart(props: {
  orgId: string | null;
  settings: AiSettings;
  onStarted: (next: AiSettings) => void;
}) {
  const { t, label } = useApp();
  const toast = useToast();
  const connections = useResource(
    props.orgId === null ? null : `ai-connections-start:${props.orgId}`,
    (signal) => api.ai.connections(signal),
  );
  const [cap, setCap] = useState("1.00");
  const [accepted, setAccepted] = useState(false);
  const [declared, setDeclared] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [result, setResult] = useState<AiTestResult | null>(null);
  const allowed = connections.data?.allowed !== false && connections.data?.editable === true;
  const kind = allowed ? startCandidate(props.settings, connections.data?.items ?? []) : null;

  async function start(event: FormEvent) {
    event.preventDefault();
    if (kind === null) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const saved = await api.ai.saveSettings(startUpdate(props.settings, kind, cap));
      toast("ok", t("ai.start.done"));
      setResult(await api.ai.test());
      props.onStarted(saved);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  if (result !== null) {
    return (
      <Notice tone="ok" title={t("ai.start.done")} live="status" testId="ai-start-result">
        {label("aiOutcome", result.outcome)}
      </Notice>
    );
  }
  if (kind === null) {
    return null;
  }
  const valid = capValid(cap);
  return (
    <form
      onSubmit={start}
      noValidate
      className="flex flex-col gap-3 rounded-lg border border-accent bg-surface p-4"
      data-testid="ai-start"
    >
      <div>
        <h3 className="text-sm font-semibold text-fg">
          {t("ai.start.title", { provider: label("aiProvider", kind) })}
        </h3>
        <p className="mt-1 max-w-3xl text-sm text-muted">{t("ai.start.lead")}</p>
      </div>
      <ErrorNotice error={error} testId="ai-start-error" />
      <Checkbox
        checked={accepted}
        onChange={setAccepted}
        label={t("ai.acknowledge")}
        testId="ai-start-accept"
      />
      <Checkbox
        checked={declared}
        onChange={setDeclared}
        label={t("ai.privacyConfirm")}
        testId="ai-start-declare"
      />
      <FieldRow className="sm:grid-cols-[minmax(0,14rem)_auto]">
        <TextField
          label={t("ai.monthlyCap")}
          value={cap}
          maxLength={17}
          inputMode="decimal"
          error={valid ? undefined : t("ai.start.capInvalid")}
          onChange={(event) => setCap(event.target.value)}
          testId="ai-start-cap"
        />
        <FieldAction>
          <Button
            type="submit"
            variant="primary"
            busy={busy}
            disabled={!valid || !accepted || !declared}
            data-testid="ai-start-run"
          >
            {t("ai.start.run")}
          </Button>
        </FieldAction>
      </FieldRow>
    </form>
  );
}
