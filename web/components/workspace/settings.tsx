"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { DataTable, EmptyState, Pagination, TabPanel, Tabs } from "@/components/kit";
import type { Column } from "@/components/kit";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  ErrorNotice,
  Fact,
  Facts,
  FieldRow,
  LinkButton,
  Notice,
  TextField,
  TextLink,
} from "@/components/ui";
import { RulesPanel } from "@/components/workspace/alerts";
import { ResourceView, useCursor, useResource, useUrlFilters } from "@/components/workspace/context";
import { MailPanel } from "@/components/workspace/mail";
import { Screen } from "@/components/workspace/shell";
import { SupportAccess } from "@/components/workspace/support";
import { MembersPanel } from "@/components/workspace/team";
import { api } from "@/lib/api/browser";
import type { AuditEntry } from "@/lib/api/types";
import type { Retention } from "@/lib/api/usage";
import type { FilterSchema } from "@/lib/filters";
import { can } from "@/lib/permissions";
import { RETENTION_FIELDS, retentionChange, retentionForm } from "@/lib/views/retention";
import type { RetentionField } from "@/lib/views/retention";

const TABS = ["members", "retention", "alerts", "mail", "support", "audit", "usage"] as const;
type TabId = (typeof TABS)[number];

const SETTINGS_FILTERS = {
  tab: { kind: "enum", values: TABS },
  before: { kind: "cursor" },
} as const satisfies FilterSchema;

const AUDIT_PAGE = 50;

function Audit() {
  const { t, time } = useApp();
  const { org } = useSession();
  const [filters, setFilters] = useUrlFilters(SETTINGS_FILTERS);
  const cursor = useCursor(filters.before, (before) => setFilters({ before }));
  const allowed = can(org, "audit.read");
  const state = useResource(allowed ? `audit:${org?.organization_id ?? ""}:${filters.before}` : null, () =>
    api.org.audit(filters.before === "" ? undefined : Number(filters.before), AUDIT_PAGE),
  );
  if (!allowed) {
    return (
      <Notice tone="warn" title={t("state.forbiddenTitle")} testId="audit-forbidden">
        {t("settings.auditForbidden")}
      </Notice>
    );
  }
  const columns: Column<AuditEntry>[] = [
    { id: "at", header: t("events.time"), cell: (row) => <span className="tabular">{time(row.at)}</span> },
    { id: "action", header: t("settings.auditAction"), mono: true, cell: (row) => row.action },
    {
      id: "actor",
      header: t("settings.auditActor"),
      cell: (row) => (
        <span className="flex flex-col">
          <span>{row.actor_type}</span>
          <code className="text-xs text-muted">{row.actor_id}</code>
        </span>
      ),
    },
    {
      id: "target",
      header: t("settings.auditTarget"),
      cell: (row) => (
        <span className="flex flex-col">
          <span>{row.target_type}</span>
          <code className="text-xs text-muted">{row.target_id}</code>
        </span>
      ),
    },
    { id: "reason", header: t("common.reason"), cell: (row) => row.reason || t("common.none") },
  ];
  return (
    <ResourceView
      state={state}
      rows={6}
      isEmpty={(data) => data.length === 0}
      empty={<EmptyState title={t("settings.auditEmpty")} testId="audit-empty" />}
    >
      {(data) => (
        <>
          <DataTable
            label={t("settings.tab.audit")}
            columns={columns}
            rows={data}
            rowKey={(row) => String(row.id)}
            testId="audit-table"
          />
          <Pagination
            label={t("settings.auditPages")}
            summary={t("events.count", { n: data.length })}
            onPrevious={cursor.previous}
            onNext={cursor.next(data.length < AUDIT_PAGE ? null : data.at(-1)?.id)}
          />
        </>
      )}
    </ResourceView>
  );
}

function RetentionForm(props: { current: Retention; editable: boolean; onSaved: () => void }) {
  const { t, time } = useApp();
  const toast = useToast();
  const { current } = props;
  const [form, setForm] = useState(() => retentionForm(current));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const change = retentionChange(current, form);
  const changed = Object.keys(change.patch).length > 0;
  function hint(field: RetentionField): string {
    const bound = current.bounds[field];
    return t("retention.range", { min: bound.min, max: bound.max });
  }
  function problem(field: RetentionField): string | undefined {
    const kind = change.problems[field];
    if (kind === undefined) {
      return undefined;
    }
    const bound = current.bounds[field];
    return t(`retention.problem.${kind}`, { min: bound.min, max: bound.max });
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!changed) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await api.retention.put(change.patch);
      toast("ok", t("retention.saved"));
      props.onSaved();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4" data-testid="retention-form">
      <ErrorNotice error={error} testId="retention-error" />
      <FieldRow gap="wide" className="md:grid-cols-3">
        {RETENTION_FIELDS.map((field) => (
          <TextField
            key={field}
            label={t(`retention.field.${field}`)}
            hint={hint(field)}
            error={problem(field)}
            type="number"
            inputMode="numeric"
            min={current.bounds[field].min}
            max={current.bounds[field].max}
            value={form[field]}
            readOnly={!props.editable}
            onChange={(event) => setForm({ ...form, [field]: event.target.value })}
            testId={`retention-${field}`}
          />
        ))}
      </FieldRow>
      <Facts>
        <Fact label={t("retention.revision")}>{current.revision}</Fact>
        <Fact label={t("retention.updated")}>
          {current.updated_at ? time(current.updated_at) : t("retention.neverChanged")}
        </Fact>
      </Facts>
      {props.editable ? (
        <div>
          <Button
            type="submit"
            variant="primary"
            busy={busy}
            disabled={!changed}
            data-testid="retention-save"
          >
            {t("common.save")}
          </Button>
        </div>
      ) : (
        <p className="text-sm text-muted" data-testid="retention-read-only">
          {t("retention.readOnly")}
        </p>
      )}
    </form>
  );
}

function RetentionPanel() {
  const { org } = useSession();
  const state = useResource("retention", (signal) => api.retention.get(signal));
  return (
    <ResourceView state={state} rows={3}>
      {(data) => (
        <RetentionForm
          key={data.revision}
          current={data}
          editable={can(org, "org.update")}
          onSaved={state.reload}
        />
      )}
    </ResourceView>
  );
}

export function Settings() {
  const { t } = useApp();
  const { org } = useSession();
  const [filters, setFilters] = useUrlFilters(SETTINGS_FILTERS);
  const visible = TABS.filter((id) => id !== "mail" || can(org, "org.update"));
  const tab: TabId = visible.find((item) => item === filters.tab) ?? "members";
  return (
    <Screen crumb="nav.settings" title={t("settings.title")} lead={t("settings.lead")}>
      <Tabs
        label={t("settings.title")}
        base="settings"
        tabs={visible.map((id) => ({ id, label: t(`settings.tab.${id}`) }))}
        value={tab}
        onChange={(next) => setFilters({ tab: next === "members" ? "" : next, before: "" })}
      />
      <TabPanel base="settings" id={tab}>
        {tab === "members" ? <MembersPanel /> : null}
        {tab === "retention" ? <RetentionPanel /> : null}
        {tab === "alerts" ? (
          can(org, "audit.read") ? (
            <>
              <div>
                <LinkButton href="/app/alerts" testId="settings-open-alerts">
                  {t("settings.openAlerts")}
                </LinkButton>
              </div>
              <RulesPanel manage={can(org, "org.update")} />
            </>
          ) : (
            <Notice tone="warn" title={t("state.forbiddenTitle")} testId="alerts-forbidden">
              {t("settings.alertsForbidden")}
            </Notice>
          )
        ) : null}
        {tab === "mail" ? <MailPanel /> : null}
        {tab === "support" ? <SupportAccess /> : null}
        {tab === "audit" ? <Audit /> : null}
        {tab === "usage" ? (
          <p className="text-sm text-fg">
            {t("settings.usageLead")} <TextLink href="/app/usage">{t("nav.usage")}</TextLink>
          </p>
        ) : null}
      </TabPanel>
    </Screen>
  );
}
