"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { useInterval, useLoad } from "@/components/hooks";
import { useReauth } from "@/components/reauth";
import {
  Badge,
  Button,
  Card,
  Dialog,
  ErrorNotice,
  Fact,
  Facts,
  Loading,
  Notice,
  TextAreaField,
} from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { HaltLevel } from "@/lib/api/types";
import { REASON_MAX, REASON_MIN, isReason } from "@/lib/api/validate";

type Action = HaltLevel | "resume";

function ReasonForm(props: {
  action: Action;
  busy: boolean;
  error: unknown;
  onSubmit: (reason: string) => void;
  onCancel: () => void;
}) {
  const { t } = useApp();
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const valid = isReason(reason);

  function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (valid) {
      props.onSubmit(reason.trim());
    }
  }

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4">
      <p className="text-sm text-muted">{t(`halt.lead.${props.action}`)}</p>
      <ErrorNotice error={props.error} testId="halt-error" />
      <TextAreaField
        label={t("common.reason")}
        hint={t("common.reasonHint", { min: REASON_MIN, max: REASON_MAX })}
        error={touched && !valid ? t("common.reasonError", { min: REASON_MIN, max: REASON_MAX }) : undefined}
        value={reason}
        maxLength={REASON_MAX}
        required
        autoFocus
        onChange={(event) => setReason(event.target.value)}
        testId="halt-reason"
      />
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={props.onCancel}>{t("common.cancel")}</Button>
        <Button
          type="submit"
          variant={props.action === "resume" ? "primary" : "danger"}
          busy={props.busy}
          data-testid="halt-confirm"
        >
          {t(`halt.action.${props.action}`)}
        </Button>
      </div>
    </form>
  );
}

export function EnforcementPanel(props: { siteId: string }) {
  const { t, time, duration } = useApp();
  const { guard, dialog } = useReauth();
  const status = useLoad(`enforcement:${props.siteId}`, (signal) =>
    api.enforcement.status(props.siteId, signal),
  );
  const [action, setAction] = useState<Action | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const [done, setDone] = useState<Action | null>(null);
  useInterval(action === null, 15000, status.reload);

  async function run(reason: string) {
    if (action === null) {
      return;
    }
    const chosen = action;
    setBusy(true);
    setFailure(undefined);
    try {
      await guard(() =>
        chosen === "resume"
          ? api.enforcement.resume(props.siteId, reason)
          : api.enforcement.halt(props.siteId, chosen, reason),
      );
      setDone(chosen);
      setAction(null);
      status.reload();
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  const data = status.data;
  const lanes = data?.depth ?? {};
  const depth =
    typeof lanes === "number"
      ? []
      : Object.entries(lanes).sort(([left], [right]) => left.localeCompare(right));
  const total = typeof lanes === "number" ? lanes : depth.reduce((sum, [, count]) => sum + count, 0);
  const paused = data?.paused_connectors ?? [];
  const alerts = (data?.alerts ?? []).filter((alert) => alert.open);
  const halt = data?.halt ?? "";

  return (
    <Card testId="enforcement-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-fg">{t("status.title")}</h2>
          <p className="mt-0.5 text-sm text-muted">{t("status.lead")}</p>
        </div>
        <div className="flex flex-wrap gap-2" role="group" aria-label={t("halt.group")}>
          <Button variant="danger" onClick={() => setAction("adds")} data-testid="halt-adds">
            {t("halt.action.adds")}
          </Button>
          <Button variant="danger" onClick={() => setAction("all")} data-testid="halt-all">
            {t("halt.action.all")}
          </Button>
          <Button onClick={() => setAction("resume")} data-testid="halt-resume">
            {t("halt.action.resume")}
          </Button>
        </div>
      </div>
      <div className="mt-4 flex flex-col gap-4">
        {done !== null ? (
          <Notice tone="ok" live="status" testId="halt-done">
            {t(`halt.done.${done}`)}
          </Notice>
        ) : null}
        {status.error !== undefined ? (
          <ErrorNotice error={status.error} testId="status-error">
            <Button onClick={status.reload}>{t("common.retry")}</Button>
          </ErrorNotice>
        ) : null}
        {data === undefined && status.error === undefined ? <Loading /> : null}
        {data !== undefined ? (
          <>
            <div className="flex flex-wrap items-center gap-2" data-testid="status-strip">
              <Badge
                tone={halt === "" ? "ok" : "bad"}
                testId="status-halt"
                data={{ halt: halt === "" ? "none" : halt }}
              >
                {t(`status.halt.${halt === "" ? "none" : halt}`)}
              </Badge>
              {halt !== "" && data.reason ? (
                <span className="text-sm text-muted">
                  {t("common.reason")}: {data.reason}
                </span>
              ) : null}
            </div>
            <Facts>
              <Fact label={t("status.depth")} testId="status-depth">
                {total}
                {depth.length > 0 ? (
                  <span className="block text-xs text-muted">
                    {depth.map(([lane, count]) => `${lane}: ${count}`).join(" · ")}
                  </span>
                ) : null}
              </Fact>
              <Fact label={t("status.oldest")} testId="status-oldest">
                {duration(data.oldest_age_seconds)}
              </Fact>
              <Fact label={t("status.overdue")} testId="status-overdue">
                {data.overdue_removals}
              </Fact>
              <Fact label={t("status.paused")} testId="status-paused">
                {paused.length}
                {paused.length > 0 ? (
                  <span className="block font-mono text-xs break-all text-muted">{paused.join(", ")}</span>
                ) : null}
              </Fact>
              <Fact label={t("status.alerts")} testId="status-alerts">
                {alerts.length}
              </Fact>
            </Facts>
            {alerts.length > 0 ? (
              <ul className="flex flex-col gap-2" aria-label={t("status.alerts")} data-testid="alert-list">
                {alerts.map((alert) => (
                  <li
                    key={alert.id}
                    className="flex flex-wrap items-center gap-2 rounded-md border border-line px-3 py-2 text-sm"
                  >
                    <Badge
                      tone={
                        alert.severity.toLowerCase() === "critical" || alert.severity.toLowerCase() === "high"
                          ? "bad"
                          : "warn"
                      }
                    >
                      {alert.severity}
                    </Badge>
                    <span className="font-medium text-fg">{alert.kind}</span>
                    {alert.code ? (
                      <code className="rounded bg-raised px-1.5 py-0.5 font-mono text-xs">{alert.code}</code>
                    ) : null}
                    {alert.connector_id ? (
                      <code className="font-mono text-xs text-muted">{alert.connector_id}</code>
                    ) : null}
                    <span className="text-xs text-muted">{time(alert.at)}</span>
                  </li>
                ))}
              </ul>
            ) : null}
          </>
        ) : null}
      </div>
      <Dialog
        open={action !== null}
        title={action === null ? "" : t(`halt.title.${action}`)}
        onClose={() => {
          setAction(null);
          setFailure(undefined);
        }}
        testId="halt-dialog"
      >
        {action !== null ? (
          <ReasonForm
            action={action}
            busy={busy}
            error={failure}
            onSubmit={(reason) => void run(reason)}
            onCancel={() => {
              setAction(null);
              setFailure(undefined);
            }}
          />
        ) : null}
      </Dialog>
      {dialog}
    </Card>
  );
}
