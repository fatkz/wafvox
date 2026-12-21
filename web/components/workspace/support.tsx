"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { DataTable, EmptyState, StateBadge } from "@/components/kit";
import type { Column } from "@/components/kit";
import { useReauth } from "@/components/reauth";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  ErrorNotice,
  FieldRow,
  Notice,
  SelectField,
  TextAreaField,
  TextField,
} from "@/components/ui";
import { ResourceView, useResource } from "@/components/workspace/context";
import { api } from "@/lib/api/browser";
import type { SupportGrant } from "@/lib/api/types";
import { REASON_MAX, REASON_MIN, isReason } from "@/lib/api/validate";
import { can } from "@/lib/permissions";

const HOURS = ["1", "4", "24", "72"] as const;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function GrantForm(props: { onGranted: () => void }) {
  const { t } = useApp();
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [reason, setReason] = useState("");
  const [hours, setHours] = useState<string>("4");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const { guard, dialog } = useReauth();
  const problems = { email: !EMAIL.test(email.trim()), reason: !isReason(reason) };
  async function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (problems.email || problems.reason) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const body = { staff_email: email.trim(), reason: reason.trim(), hours: Number(hours) };
      await guard(() => api.support.grant(body));
      toast("ok", t("support.granted"));
      setEmail("");
      setReason("");
      setTouched(false);
      props.onGranted();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <form
        onSubmit={submit}
        noValidate
        className="flex flex-col gap-3 rounded-lg border border-line bg-surface p-3"
        data-testid="support-form"
      >
        <ErrorNotice error={error} testId="support-error" />
        <FieldRow className="md:grid-cols-2">
          <TextField
            label={t("support.staffEmail")}
            hint={t("support.staffEmailHint")}
            error={touched && problems.email ? t("signup.emailError") : undefined}
            type="email"
            value={email}
            maxLength={254}
            onChange={(event) => setEmail(event.target.value)}
            testId="support-email"
          />
          <SelectField
            label={t("support.hours")}
            value={hours}
            onChange={(event) => setHours(event.target.value)}
            testId="support-hours"
          >
            {HOURS.map((item) => (
              <option key={item} value={item}>
                {t("unit.hours", { n: item })}
              </option>
            ))}
          </SelectField>
        </FieldRow>
        <TextAreaField
          label={t("common.reason")}
          hint={t("common.reasonHint", { min: REASON_MIN, max: REASON_MAX })}
          error={
            touched && problems.reason
              ? t("common.reasonError", { min: REASON_MIN, max: REASON_MAX })
              : undefined
          }
          value={reason}
          maxLength={REASON_MAX}
          onChange={(event) => setReason(event.target.value)}
          testId="support-reason"
        />
        <div>
          <Button type="submit" variant="primary" busy={busy} data-testid="support-submit">
            {t("support.grant")}
          </Button>
        </div>
      </form>
      {dialog}
    </>
  );
}

export function SupportAccess() {
  const { t, time } = useApp();
  const { org } = useSession();
  const toast = useToast();
  const allowed = can(org, "support.grant");
  const state = useResource(allowed ? `support-grants:${org?.organization_id ?? ""}` : null, (signal) =>
    api.support.list(signal),
  );
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  if (!allowed) {
    return (
      <Notice tone="warn" title={t("state.forbiddenTitle")} testId="support-forbidden">
        {t("support.forbidden")}
      </Notice>
    );
  }
  async function revoke(grant: SupportGrant) {
    setBusy(grant.id);
    setError(undefined);
    try {
      await api.support.revoke(grant.id);
      toast("ok", t("support.revoked"));
      state.reload();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }
  const columns: Column<SupportGrant>[] = [
    {
      id: "state",
      header: t("connector.state"),
      cell: (row) => (
        <StateBadge state={row.active ? "review" : "neutral"} testId="support-state">
          {row.active ? t("support.active") : row.revoked_at ? t("support.wasRevoked") : t("support.expired")}
        </StateBadge>
      ),
    },
    { id: "reason", header: t("common.reason"), cell: (row) => row.reason },
    { id: "staff", header: t("support.staff"), mono: true, cell: (row) => row.staff_user_id },
    {
      id: "created",
      header: t("support.created"),
      cell: (row) => <span className="tabular">{time(row.created_at)}</span>,
    },
    {
      id: "expires",
      header: t("support.expires"),
      cell: (row) => <span className="tabular">{time(row.expires_at)}</span>,
    },
    {
      id: "actions",
      header: t("integrations.actions"),
      cell: (row) =>
        row.active ? (
          <Button
            variant="ghost"
            busy={busy === row.id}
            onClick={() => void revoke(row)}
            data-testid="support-revoke"
          >
            {t("revoke.open")}
          </Button>
        ) : (
          t("common.none")
        ),
    },
  ];
  return (
    <>
      <p className="max-w-3xl text-sm text-muted">{t("support.lead")}</p>
      <GrantForm onGranted={state.reload} />
      <ErrorNotice error={error} testId="support-list-error" />
      <ResourceView
        state={state}
        rows={2}
        isEmpty={(data) => data.length === 0}
        empty={
          <EmptyState title={t("support.emptyTitle")} lead={t("support.emptyLead")} testId="support-empty" />
        }
      >
        {(data) => (
          <DataTable
            label={t("settings.tab.support")}
            columns={columns}
            rows={data}
            rowKey={(row) => row.id}
            testId="support-table"
          />
        )}
      </ResourceView>
    </>
  );
}
