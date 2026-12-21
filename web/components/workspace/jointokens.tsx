"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { DataTable, EmptyState, StateBadge } from "@/components/kit";
import type { Column } from "@/components/kit";
import { useReauth } from "@/components/reauth";
import { useToast } from "@/components/toast";
import { Button, Dialog, ErrorNotice, FieldRow, Notice, TextAreaField, TextField } from "@/components/ui";
import { ResourceView, useResource } from "@/components/workspace/context";
import { api } from "@/lib/api/browser";
import type { JoinToken } from "@/lib/api/types";
import {
  JOIN_HOURS_MAX,
  JOIN_LABEL_MAX,
  JOIN_USES_MAX,
  joinTokenRequest,
  tokenTone,
} from "@/lib/views/jointokens";

function CreateForm(props: { site: string; onCreated: (token: JoinToken & { token: string }) => void }) {
  const { t } = useApp();
  const { guard, dialog } = useReauth();
  const [form, setForm] = useState({ label: "", hours: "24", maxUses: "" });
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const request = joinTokenRequest(form);
  const problems = request.ok ? {} : request.problems;
  async function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (!request.ok) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      props.onCreated(await guard(() => api.agents.joinTokens.create(props.site, request.body)));
      setForm({ label: "", hours: "24", maxUses: "" });
      setTouched(false);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      onSubmit={submit}
      noValidate
      className="flex flex-col gap-3 rounded-lg border border-line bg-surface p-3"
      data-testid="join-create"
    >
      <ErrorNotice error={error} testId="join-error" />
      <FieldRow className="md:grid-cols-3">
        <TextField
          label={t("join.label")}
          error={touched && problems.label ? t("join.labelError", { max: JOIN_LABEL_MAX }) : undefined}
          value={form.label}
          maxLength={JOIN_LABEL_MAX}
          onChange={(event) => setForm({ ...form, label: event.target.value })}
          testId="join-label"
        />
        <TextField
          label={t("join.hours")}
          hint={t("join.hoursHint", { max: JOIN_HOURS_MAX })}
          error={touched && problems.hours ? t("join.hoursError", { max: JOIN_HOURS_MAX }) : undefined}
          inputMode="numeric"
          value={form.hours}
          onChange={(event) => setForm({ ...form, hours: event.target.value })}
          testId="join-hours"
        />
        <TextField
          label={t("join.maxUses")}
          hint={t("join.maxUsesHint")}
          error={touched && problems.maxUses ? t("join.maxUsesError", { max: JOIN_USES_MAX }) : undefined}
          optional
          inputMode="numeric"
          value={form.maxUses}
          onChange={(event) => setForm({ ...form, maxUses: event.target.value })}
          testId="join-max-uses"
        />
      </FieldRow>
      <div>
        <Button type="submit" variant="primary" busy={busy} data-testid="join-submit">
          {t("join.create")}
        </Button>
      </div>
      {dialog}
    </form>
  );
}

function RevokeForm(props: { site: string; token: JoinToken; onDone: (changed: boolean) => void }) {
  const { t } = useApp();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await api.agents.joinTokens.revoke(props.site, props.token.id, reason);
      props.onDone(true);
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4">
      <p className="text-sm text-muted">{t("join.revokeLead", { label: props.token.label })}</p>
      <ErrorNotice error={error} testId="join-revoke-error" />
      <TextAreaField
        label={t("common.reason")}
        optional
        value={reason}
        maxLength={250}
        onChange={(event) => setReason(event.target.value)}
        testId="join-revoke-reason"
      />
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={() => props.onDone(false)}>{t("common.cancel")}</Button>
        <Button type="submit" variant="danger" busy={busy} data-testid="join-revoke-confirm">
          {t("revoke.submit")}
        </Button>
      </div>
    </form>
  );
}

export function JoinTokens(props: { site: string; manage: boolean; verified: boolean }) {
  const { t, time, number, label } = useApp();
  const toast = useToast();
  const state = useResource(`join-tokens:${props.site}`, (signal) =>
    api.agents.joinTokens.list(props.site, signal),
  );
  const [shown, setShown] = useState<(JoinToken & { token: string }) | null>(null);
  const [revoking, setRevoking] = useState<JoinToken | null>(null);
  const columns: Column<JoinToken>[] = [
    { id: "label", header: t("join.label"), cell: (row) => <span className="font-medium">{row.label}</span> },
    {
      id: "status",
      header: t("connector.state"),
      cell: (row) => (
        <StateBadge state={tokenTone(row.status)} testId="join-status">
          {label("joinStatus", row.status)}
        </StateBadge>
      ),
    },
    {
      id: "uses",
      header: t("join.uses"),
      align: "end",
      cell: (row) =>
        row.max_uses === null ? number(row.uses) : `${number(row.uses)} / ${number(row.max_uses)}`,
    },
    { id: "refused", header: t("join.refused"), align: "end", cell: (row) => number(row.refused_attempts) },
    {
      id: "expires",
      header: t("join.expires"),
      cell: (row) => <span className="tabular">{time(row.expires_at)}</span>,
    },
    {
      id: "used",
      header: t("join.lastUsed"),
      cell: (row) => <span className="tabular">{time(row.last_used_at)}</span>,
    },
    ...(props.manage
      ? [
          {
            id: "actions",
            header: t("integrations.actions"),
            cell: (row: JoinToken) =>
              row.status === "active" ? (
                <Button variant="ghost" onClick={() => setRevoking(row)} data-testid="join-revoke">
                  {t("revoke.open")}
                </Button>
              ) : (
                t("common.none")
              ),
          } satisfies Column<JoinToken>,
        ]
      : []),
  ];
  return (
    <section className="flex flex-col gap-4" id="join-tokens" data-testid="join-tokens">
      <h2 className="text-sm font-semibold text-fg">{t("join.title")}</h2>
      <p className="max-w-3xl text-sm text-muted">{t("join.lead")}</p>
      {props.manage ? (
        props.verified ? (
          <CreateForm
            site={props.site}
            onCreated={(token) => {
              setShown(token);
              state.reload();
            }}
          />
        ) : (
          <Notice tone="info" testId="join-unverified">
            {t("join.unverified")}
          </Notice>
        )
      ) : (
        <p className="text-sm text-muted" data-testid="join-read-only">
          {t("join.readOnly")}
        </p>
      )}
      <ResourceView
        state={state}
        rows={2}
        isEmpty={(data) => data.length === 0}
        empty={<EmptyState title={t("join.emptyTitle")} lead={t("join.emptyLead")} testId="join-empty" />}
      >
        {(data) => (
          <DataTable
            label={t("join.title")}
            columns={columns}
            rows={data}
            rowKey={(row) => row.id}
            testId="join-table"
          />
        )}
      </ResourceView>
      <Dialog
        open={shown !== null}
        title={t("join.tokenTitle")}
        onClose={() => setShown(null)}
        testId="join-token-dialog"
      >
        {shown ? (
          <>
            <Notice tone="warn" title={t("join.tokenOnce")} testId="join-token-once">
              {t("join.tokenLead", { label: shown.label, at: time(shown.expires_at) })}
            </Notice>
            <TextField
              label={t("join.token")}
              value={shown.token}
              readOnly
              spellCheck={false}
              onFocus={(event) => event.target.select()}
              className="font-mono"
              testId="join-token-value"
            />
            <div className="flex justify-end">
              <Button variant="primary" onClick={() => setShown(null)} data-testid="join-token-stored">
                {t("join.tokenStored")}
              </Button>
            </div>
          </>
        ) : null}
      </Dialog>
      <Dialog
        open={revoking !== null}
        title={t("join.revokeTitle")}
        onClose={() => setRevoking(null)}
        testId="join-revoke-dialog"
      >
        {revoking ? (
          <RevokeForm
            site={props.site}
            token={revoking}
            onDone={(changed) => {
              setRevoking(null);
              if (changed) {
                toast("ok", t("join.revoked"));
                state.reload();
              }
            }}
          />
        ) : null}
      </Dialog>
    </section>
  );
}
