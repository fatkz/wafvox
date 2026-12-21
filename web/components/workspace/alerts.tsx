"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { Checkbox, DataTable, EmptyState, ForbiddenState, Pagination, StateBadge } from "@/components/kit";
import { Switch, TabPanel, Tabs } from "@/components/kit";
import type { Column } from "@/components/kit";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  Dialog,
  ErrorNotice,
  FieldAction,
  FieldRow,
  Notice,
  SelectField,
  TextAreaField,
  TextField,
} from "@/components/ui";
import { ResourceView, useCursor, useResource, useUrlFilters } from "@/components/workspace/context";
import { Screen } from "@/components/workspace/shell";
import { ALERT_CHANNELS, ALERT_KINDS, ALERT_SEVERITIES, ALERT_STATES } from "@/lib/api/alerts";
import { DELIVERY_CHANNELS, DELIVERY_STATES, ENDPOINT_KINDS } from "@/lib/api/alerts";
import type {
  Alert,
  AlertDelivery,
  AlertRule,
  AlertWebhook,
  EndpointKind,
  WebhookTestResult,
} from "@/lib/api/alerts";
import { api } from "@/lib/api/browser";
import type { FilterSchema } from "@/lib/filters";
import { can } from "@/lib/permissions";
import { MAX_MUTE_MINUTES, MAX_MUTE_REASON, alertState, muteRequest, nextAfter } from "@/lib/views/alerts";
import { thresholdRows, webhookProblem } from "@/lib/views/alerts";

const TABS = ["alerts", "rules", "webhooks", "deliveries"] as const;
type TabId = (typeof TABS)[number];
const CURSOR = { kind: "text", pattern: /^[A-Za-z0-9._~-]+$/, max: 80 } as const;

const ALERT_FILTERS = {
  tab: { kind: "enum", values: TABS },
  state: { kind: "enum", values: ALERT_STATES },
  severity: { kind: "enum", values: ALERT_SEVERITIES },
  kind: { kind: "enum", values: ALERT_KINDS },
  channel: { kind: "enum", values: DELIVERY_CHANNELS },
  delivery: { kind: "enum", values: DELIVERY_STATES },
  after: CURSOR,
} as const satisfies FilterSchema;

const PAGE = 50;
const MUTE_PRESETS = ["60", "240", "1440", "10080"] as const;

function numbersText(values: Record<string, number> | null): string {
  return Object.entries(values ?? {})
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([name, value]) => `${name}=${value}`)
    .join(" · ");
}

function MuteForm(props: { alert: Alert; onDone: (changed: boolean) => void }) {
  const { t, label, duration } = useApp();
  const [minutes, setMinutes] = useState<string>("60");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const request = muteRequest(minutes, reason);
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!request.ok) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await api.alerts.mute(props.alert.id, request.body);
      props.onDone(true);
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4">
      <p className="text-sm text-muted">
        {t("alerts.muteLead", { kind: label("alertKind", props.alert.kind) })}
      </p>
      <ErrorNotice error={error} testId="mute-error" />
      <SelectField
        label={t("alerts.muteFor")}
        value={minutes}
        onChange={(event) => setMinutes(event.target.value)}
        testId="mute-minutes"
      >
        {MUTE_PRESETS.map((preset) => (
          <option key={preset} value={preset}>
            {duration(Number(preset) * 60)}
          </option>
        ))}
        <option value={String(MAX_MUTE_MINUTES)}>{t("alerts.muteLongest")}</option>
      </SelectField>
      <TextAreaField
        label={t("common.reason")}
        optional
        error={!request.ok && request.problem === "reason" ? t("alerts.muteReasonError") : undefined}
        value={reason}
        maxLength={MAX_MUTE_REASON}
        onChange={(event) => setReason(event.target.value)}
        testId="mute-reason"
      />
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={() => props.onDone(false)}>{t("common.cancel")}</Button>
        <Button type="submit" variant="primary" busy={busy} disabled={!request.ok} data-testid="mute-submit">
          {t("alerts.mute")}
        </Button>
      </div>
    </form>
  );
}

function AlertList(props: { manage: boolean }) {
  const { t, time, label } = useApp();
  const toast = useToast();
  const [filters, setFilters] = useUrlFilters(ALERT_FILTERS);
  const cursor = useCursor(filters.after, (after) => setFilters({ after }));
  const [muting, setMuting] = useState<Alert | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const state = useResource(
    `alerts:${filters.state}:${filters.severity}:${filters.kind}:${filters.after}`,
    (signal) =>
      api.alerts.list(
        {
          state: filters.state,
          kind: filters.kind,
          severity: filters.severity,
          after: filters.after,
          limit: PAGE,
        },
        signal,
      ),
    { live: filters.after === "" },
  );
  function choose(patch: Partial<typeof filters>) {
    cursor.reset();
    setFilters({ ...patch, after: "" });
  }
  async function unmute(alert: Alert) {
    setBusy(alert.id);
    setError(undefined);
    try {
      await api.alerts.unmute(alert.id);
      toast("ok", t("alerts.unmuted"));
      state.reload();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }
  const columns: Column<Alert>[] = [
    {
      id: "kind",
      header: t("alerts.kind"),
      cell: (row) => <span className="font-medium">{label("alertKind", row.kind)}</span>,
    },
    {
      id: "state",
      header: t("connector.state"),
      cell: (row) => (
        <StateBadge state={alertState(row)} testId="alert-state">
          {`${label("alertView", row.state)} · ${label("alertSeverity", row.severity)}`}
        </StateBadge>
      ),
    },
    {
      id: "numbers",
      header: t("alerts.numbers"),
      mono: true,
      cell: (row) => numbersText(row.numbers) || t("common.none"),
    },
    { id: "occurrences", header: t("alerts.occurrences"), align: "end", cell: (row) => row.occurrences },
    {
      id: "opened",
      header: t("alerts.opened"),
      cell: (row) => <span className="tabular">{time(row.opened_at)}</span>,
    },
    {
      id: "last",
      header: t("alerts.lastSeen"),
      cell: (row) => <span className="tabular">{time(row.last_seen_at)}</span>,
    },
    {
      id: "until",
      header: t("alerts.mutedUntil"),
      cell: (row) =>
        row.state === "recovered" ? (
          <span className="tabular">{time(row.recovered_at)}</span>
        ) : row.muted_until ? (
          <span className="tabular">{time(row.muted_until)}</span>
        ) : (
          t("common.none")
        ),
    },
    ...(props.manage
      ? [
          {
            id: "actions",
            header: t("integrations.actions"),
            cell: (row: Alert) =>
              row.state === "open" ? (
                <Button variant="ghost" onClick={() => setMuting(row)} data-testid="alert-mute">
                  {t("alerts.mute")}
                </Button>
              ) : row.state === "muted" ? (
                <Button
                  variant="ghost"
                  busy={busy === row.id}
                  onClick={() => void unmute(row)}
                  data-testid="alert-unmute"
                >
                  {t("alerts.unmute")}
                </Button>
              ) : (
                t("common.none")
              ),
          } satisfies Column<Alert>,
        ]
      : []),
  ];
  return (
    <>
      <FieldRow className="sm:grid-cols-3">
        <SelectField
          label={t("connector.state")}
          value={filters.state}
          onChange={(event) => choose({ state: event.target.value })}
          testId="alerts-state"
        >
          <option value="">{t("common.all")}</option>
          {ALERT_STATES.map((item) => (
            <option key={item} value={item}>
              {label("alertView", item)}
            </option>
          ))}
        </SelectField>
        <SelectField
          label={t("alerts.severity")}
          value={filters.severity}
          onChange={(event) => choose({ severity: event.target.value })}
          testId="alerts-severity"
        >
          <option value="">{t("common.all")}</option>
          {ALERT_SEVERITIES.map((item) => (
            <option key={item} value={item}>
              {label("alertSeverity", item)}
            </option>
          ))}
        </SelectField>
        <SelectField
          label={t("alerts.kind")}
          value={filters.kind}
          onChange={(event) => choose({ kind: event.target.value })}
          testId="alerts-kind"
        >
          <option value="">{t("common.all")}</option>
          {ALERT_KINDS.map((item) => (
            <option key={item} value={item}>
              {label("alertKind", item)}
            </option>
          ))}
        </SelectField>
      </FieldRow>
      <ErrorNotice error={error} testId="alerts-error" />
      <ResourceView
        state={state}
        rows={5}
        isEmpty={(data) => data.length === 0}
        empty={
          <EmptyState title={t("alerts.emptyTitle")} lead={t("alerts.emptyLead")} testId="alerts-empty" />
        }
      >
        {(data) => (
          <>
            <DataTable
              label={t("alerts.tab.alerts")}
              columns={columns}
              rows={data}
              rowKey={(row) => row.id}
              testId="alerts-table"
            />
            <Pagination
              label={t("alerts.pages")}
              summary={t("events.count", { n: data.length })}
              onPrevious={cursor.previous}
              onNext={cursor.next(nextAfter(data, PAGE))}
            />
          </>
        )}
      </ResourceView>
      <Dialog
        open={muting !== null}
        title={t("alerts.muteTitle")}
        onClose={() => setMuting(null)}
        testId="mute-dialog"
      >
        {muting ? (
          <MuteForm
            alert={muting}
            onDone={(changed) => {
              setMuting(null);
              if (changed) {
                toast("ok", t("alerts.muted"));
                state.reload();
              }
            }}
          />
        ) : null}
      </Dialog>
    </>
  );
}

function RuleForm(props: { rule: AlertRule; onDone: (changed: boolean) => void }) {
  const { t, label } = useApp();
  const { rule } = props;
  const [severity, setSeverity] = useState(rule.severity);
  const [cooldown, setCooldown] = useState(String(rule.cooldown_seconds));
  const [resolveAfter, setResolveAfter] = useState(String(rule.resolve_after));
  const [channels, setChannels] = useState<string[]>(rule.channels ?? []);
  const [thresholds, setThresholds] = useState<Record<string, string>>(
    Object.fromEntries(thresholdRows(rule).map(([name, value]) => [name, String(value)])),
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const whole = (raw: string) => /^[0-9]{1,10}$/.test(raw.trim());
  const valid =
    whole(cooldown) && whole(resolveAfter) && channels.length > 0 && Object.values(thresholds).every(whole);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await api.alerts.rules.update(rule.id, {
        severity,
        cooldown_seconds: Number(cooldown),
        resolve_after: Number(resolveAfter),
        channels,
        thresholds: Object.fromEntries(
          Object.entries(thresholds).map(([name, value]) => [name, Number(value)]),
        ),
      });
      props.onDone(true);
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4" data-testid="rule-form">
      <ErrorNotice error={error} testId="rule-error" />
      <SelectField
        label={t("alerts.severity")}
        value={severity}
        onChange={(event) => setSeverity(event.target.value)}
        testId="rule-severity"
      >
        {ALERT_SEVERITIES.map((item) => (
          <option key={item} value={item}>
            {label("alertSeverity", item)}
          </option>
        ))}
      </SelectField>
      {Object.keys(thresholds).map((name) => (
        <TextField
          key={name}
          label={t("alerts.threshold", { name })}
          type="number"
          min={0}
          value={thresholds[name] ?? ""}
          onChange={(event) => setThresholds({ ...thresholds, [name]: event.target.value })}
          testId={`rule-threshold-${name}`}
        />
      ))}
      <FieldRow gap="wide" className="sm:grid-cols-2">
        <TextField
          label={t("alerts.cooldown")}
          hint={t("alerts.cooldownHint")}
          type="number"
          min={60}
          value={cooldown}
          onChange={(event) => setCooldown(event.target.value)}
          testId="rule-cooldown"
        />
        <TextField
          label={t("alerts.resolveAfter")}
          hint={t("alerts.resolveAfterHint")}
          type="number"
          min={1}
          value={resolveAfter}
          onChange={(event) => setResolveAfter(event.target.value)}
          testId="rule-resolve-after"
        />
      </FieldRow>
      <fieldset className="flex flex-col">
        <legend className="mb-1 text-sm font-medium text-fg">{t("alerts.channels")}</legend>
        {ALERT_CHANNELS.map((channel) => (
          <Checkbox
            key={channel}
            checked={channels.includes(channel)}
            onChange={(checked) =>
              setChannels(
                ALERT_CHANNELS.filter((item) => (item === channel ? checked : channels.includes(item))),
              )
            }
            label={label("alertChannel", channel)}
            testId={`rule-channel-${channel}`}
          />
        ))}
      </fieldset>
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={() => props.onDone(false)}>{t("common.cancel")}</Button>
        <Button type="submit" variant="primary" busy={busy} disabled={!valid} data-testid="rule-save">
          {t("common.save")}
        </Button>
      </div>
    </form>
  );
}

export function RulesPanel(props: { manage: boolean }) {
  const { t, label, duration } = useApp();
  const toast = useToast();
  const state = useResource("alert-rules", (signal) => api.alerts.rules.list(signal));
  const [editing, setEditing] = useState<AlertRule | null>(null);
  const [removing, setRemoving] = useState<AlertRule | null>(null);
  const [kind, setKind] = useState<string>(ALERT_KINDS[0]);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  async function run(key: string, action: () => Promise<unknown>, message: string) {
    setBusy(key);
    setError(undefined);
    try {
      await action();
      toast("ok", message);
      state.reload();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }
  const columns: Column<AlertRule>[] = [
    {
      id: "kind",
      header: t("alerts.kind"),
      cell: (row) => (
        <span className="flex flex-col">
          <span className="font-medium">{label("alertKind", row.kind)}</span>
          {row.default ? <span className="text-xs text-muted">{t("alerts.defaultRule")}</span> : null}
        </span>
      ),
    },
    {
      id: "enabled",
      header: t("alerts.enabled"),
      cell: (row) =>
        props.manage ? (
          <Switch
            checked={row.enabled}
            disabled={busy === row.id}
            label={row.enabled ? t("settings.alertEnabled") : t("settings.alertDisabled")}
            onChange={(enabled) =>
              void run(row.id, () => api.alerts.rules.update(row.id, { enabled }), t("alerts.ruleSaved"))
            }
            testId="rule-enabled"
          />
        ) : row.enabled ? (
          t("settings.alertEnabled")
        ) : (
          t("settings.alertDisabled")
        ),
    },
    { id: "severity", header: t("alerts.severity"), cell: (row) => label("alertSeverity", row.severity) },
    {
      id: "thresholds",
      header: t("alerts.thresholds"),
      mono: true,
      cell: (row) =>
        thresholdRows(row)
          .map(([name, value]) => `${name}=${value}`)
          .join(" · ") || t("common.none"),
    },
    { id: "cooldown", header: t("alerts.cooldown"), cell: (row) => duration(row.cooldown_seconds) },
    { id: "resolve", header: t("alerts.resolveAfter"), align: "end", cell: (row) => row.resolve_after },
    {
      id: "channels",
      header: t("alerts.channels"),
      cell: (row) => (row.channels ?? []).map((channel) => label("alertChannel", channel)).join(", "),
    },
    ...(props.manage
      ? [
          {
            id: "actions",
            header: t("integrations.actions"),
            cell: (row: AlertRule) => (
              <span className="flex flex-wrap gap-1.5">
                <Button variant="ghost" onClick={() => setEditing(row)} data-testid="rule-edit">
                  {t("connector.edit")}
                </Button>
                <Button variant="ghost" onClick={() => setRemoving(row)} data-testid="rule-remove">
                  {t("common.remove")}
                </Button>
              </span>
            ),
          } satisfies Column<AlertRule>,
        ]
      : []),
  ];
  return (
    <>
      <p className="max-w-3xl text-sm text-muted">{t("alerts.rulesLead")}</p>
      <ErrorNotice error={error} testId="rules-error" />
      {props.manage ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void run("create", () => api.alerts.rules.create({ kind }), t("alerts.ruleCreated"));
          }}
          noValidate
          className="rounded-lg border border-line bg-surface p-3"
          data-testid="rule-create"
        >
          <FieldRow className="grid-cols-[minmax(0,18rem)_auto]">
            <SelectField
              label={t("alerts.newRule")}
              hint={t("alerts.newRuleHint")}
              value={kind}
              onChange={(event) => setKind(event.target.value)}
              testId="rule-kind"
            >
              {ALERT_KINDS.map((item) => (
                <option key={item} value={item}>
                  {label("alertKind", item)}
                </option>
              ))}
            </SelectField>
            <FieldAction>
              <Button
                type="submit"
                variant="primary"
                busy={busy === "create"}
                data-testid="rule-create-submit"
              >
                {t("alerts.addRule")}
              </Button>
            </FieldAction>
          </FieldRow>
        </form>
      ) : null}
      <ResourceView
        state={state}
        rows={5}
        isEmpty={(data) => data.length === 0}
        empty={<EmptyState title={t("settings.alertsEmpty")} testId="rules-empty" />}
      >
        {(data) => (
          <DataTable
            label={t("alerts.tab.rules")}
            columns={columns}
            rows={data}
            rowKey={(row) => row.id}
            testId="rules-table"
          />
        )}
      </ResourceView>
      <Dialog
        open={editing !== null}
        title={editing ? t("alerts.editRule", { kind: label("alertKind", editing.kind) }) : ""}
        onClose={() => setEditing(null)}
        testId="rule-dialog"
      >
        {editing ? (
          <RuleForm
            key={editing.id}
            rule={editing}
            onDone={(changed) => {
              setEditing(null);
              if (changed) {
                toast("ok", t("alerts.ruleSaved"));
                state.reload();
              }
            }}
          />
        ) : null}
      </Dialog>
      <Dialog
        open={removing !== null}
        title={t("alerts.removeRuleTitle")}
        onClose={() => setRemoving(null)}
        testId="rule-remove-dialog"
      >
        {removing ? (
          <>
            <p className="text-sm text-muted">
              {t("alerts.removeRuleLead", { kind: label("alertKind", removing.kind) })}
            </p>
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setRemoving(null)}>{t("common.cancel")}</Button>
              <Button
                variant="danger"
                onClick={() => {
                  const target = removing;
                  setRemoving(null);
                  void run(target.id, () => api.alerts.rules.remove(target.id), t("alerts.ruleRemoved"));
                }}
                data-testid="rule-remove-confirm"
              >
                {t("common.remove")}
              </Button>
            </div>
          </>
        ) : null}
      </Dialog>
    </>
  );
}

function Webhooks(props: { manage: boolean }) {
  const { t, time, label } = useApp();
  const toast = useToast();
  const state = useResource("alert-webhooks", (signal) => api.alerts.webhooks.list(signal));
  const [kind, setKind] = useState<EndpointKind>("webhook");
  const [url, setUrl] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const [secret, setSecret] = useState<{ target: string; value: string; version: number } | null>(null);
  const [tested, setTested] = useState<WebhookTestResult | null>(null);
  const [removing, setRemoving] = useState<AlertWebhook | null>(null);
  const problem = webhookProblem(url);

  async function run(key: string, action: () => Promise<void>) {
    setBusy(key);
    setError(undefined);
    try {
      await action();
      state.reload();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }
  function create(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (problem !== "") {
      return;
    }
    void run("create", async () => {
      const created = await api.alerts.webhooks.create(url.trim(), kind);
      if (created.secret) {
        setSecret({ target: created.url, value: created.secret, version: created.secret_version });
      }
      setUrl("");
      setTouched(false);
    });
  }
  const columns: Column<AlertWebhook>[] = [
    {
      id: "kind",
      header: t("alerts.webhookKind"),
      cell: (row) => <span data-testid="webhook-kind-cell">{label("alertChannel", row.kind)}</span>,
    },
    { id: "url", header: t("alerts.webhookAddress"), mono: true, cell: (row) => row.url },
    {
      id: "enabled",
      header: t("alerts.enabled"),
      cell: (row) =>
        props.manage ? (
          <Switch
            checked={row.enabled}
            disabled={busy === `enabled:${row.id}`}
            label={row.enabled ? t("settings.alertEnabled") : t("settings.alertDisabled")}
            onChange={(enabled) =>
              void run(`enabled:${row.id}`, async () => {
                await api.alerts.webhooks.update(row.id, { enabled });
              })
            }
            testId="webhook-enabled"
          />
        ) : row.enabled ? (
          t("settings.alertEnabled")
        ) : (
          t("settings.alertDisabled")
        ),
    },
    {
      id: "version",
      header: t("alerts.secretVersion"),
      align: "end",
      cell: (row) => (row.kind === "webhook" ? row.secret_version : t("common.none")),
    },
    {
      id: "status",
      header: t("alerts.lastStatus"),
      cell: (row) => (
        <StateBadge
          state={row.consecutive_failures > 0 ? "review" : row.last_status_class === "" ? "neutral" : "allow"}
        >
          {row.last_status_class === ""
            ? t("alerts.neverDelivered")
            : t("alerts.statusClass", { status: row.last_status_class, n: row.consecutive_failures })}
        </StateBadge>
      ),
    },
    {
      id: "last",
      header: t("alerts.lastDelivery"),
      cell: (row) => <span className="tabular">{time(row.last_delivery_at)}</span>,
    },
    ...(props.manage
      ? [
          {
            id: "actions",
            header: t("integrations.actions"),
            cell: (row: AlertWebhook) => (
              <span className="flex flex-wrap gap-1.5">
                <Button
                  variant="ghost"
                  busy={busy === `test:${row.id}`}
                  onClick={() =>
                    void run(`test:${row.id}`, async () => {
                      setTested(await api.alerts.webhooks.test(row.id));
                    })
                  }
                  data-testid="webhook-test"
                >
                  {t("alerts.sendTest")}
                </Button>
                {row.kind === "webhook" ? (
                  <Button
                    variant="ghost"
                    busy={busy === `rotate:${row.id}`}
                    onClick={() =>
                      void run(`rotate:${row.id}`, async () => {
                        const rotated = await api.alerts.webhooks.rotate(row.id);
                        setSecret({
                          target: rotated.url,
                          value: rotated.secret ?? "",
                          version: rotated.secret_version,
                        });
                      })
                    }
                    data-testid="webhook-rotate"
                  >
                    {t("alerts.rotate")}
                  </Button>
                ) : null}
                <Button variant="ghost" onClick={() => setRemoving(row)} data-testid="webhook-remove">
                  {t("common.remove")}
                </Button>
              </span>
            ),
          } satisfies Column<AlertWebhook>,
        ]
      : []),
  ];
  return (
    <>
      <p className="max-w-3xl text-sm text-muted">{t("alerts.webhooksLead")}</p>
      <ErrorNotice error={error} testId="webhooks-error" />
      {props.manage ? (
        <form
          onSubmit={create}
          noValidate
          className="rounded-lg border border-line bg-surface p-3"
          data-testid="webhook-create"
        >
          <FieldRow className="sm:grid-cols-[12rem_minmax(0,36rem)_auto]">
            <SelectField
              label={t("alerts.webhookKind")}
              value={kind}
              onChange={(event) =>
                setKind(ENDPOINT_KINDS.find((item) => item === event.target.value) ?? "webhook")
              }
              testId="webhook-kind"
            >
              {ENDPOINT_KINDS.map((item) => (
                <option key={item} value={item}>
                  {label("alertChannel", item)}
                </option>
              ))}
            </SelectField>
            <TextField
              label={t("alerts.webhookNew")}
              hint={
                kind === "slack"
                  ? t("alerts.webhookHintSlack")
                  : kind === "teams"
                    ? t("alerts.webhookHintTeams")
                    : t("alerts.webhookHint")
              }
              error={touched && problem !== "" ? t(`alerts.webhookError.${problem}`) : undefined}
              value={url}
              inputMode="url"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={2000}
              onChange={(event) => setUrl(event.target.value)}
              testId="webhook-url"
            />
            <FieldAction>
              <Button
                type="submit"
                variant="primary"
                busy={busy === "create"}
                data-testid="webhook-create-submit"
              >
                {t("alerts.webhookAdd")}
              </Button>
            </FieldAction>
          </FieldRow>
        </form>
      ) : null}
      {tested ? (
        <Notice
          tone={tested.state === "delivered" ? "ok" : "warn"}
          title={t("alerts.testResult", { state: tested.state })}
          live="status"
          testId="webhook-test-result"
        >
          <code className="text-xs">
            {[tested.status_class, tested.error_class, `${tested.duration_ms} ms`]
              .filter(Boolean)
              .join(" · ")}
          </code>
        </Notice>
      ) : null}
      <ResourceView
        state={state}
        rows={3}
        isEmpty={(data) => data.length === 0}
        empty={
          <EmptyState
            title={t("alerts.webhooksEmpty")}
            lead={t("alerts.webhooksEmptyLead")}
            testId="webhooks-empty"
          />
        }
      >
        {(data) => (
          <DataTable
            label={t("alerts.tab.webhooks")}
            columns={columns}
            rows={data}
            rowKey={(row) => row.id}
            testId="webhooks-table"
          />
        )}
      </ResourceView>
      <Dialog
        open={secret !== null}
        title={t("alerts.secretTitle")}
        onClose={() => setSecret(null)}
        testId="secret-dialog"
      >
        {secret ? (
          <>
            <Notice tone="warn" title={t("alerts.secretOnce")} testId="secret-once">
              {t("alerts.secretLead", { target: secret.target, n: secret.version })}
            </Notice>
            <TextField
              label={t("alerts.secret")}
              value={secret.value}
              readOnly
              spellCheck={false}
              onFocus={(event) => event.target.select()}
              className="font-mono"
              testId="secret-value"
            />
            <div className="flex justify-end">
              <Button variant="primary" onClick={() => setSecret(null)} data-testid="secret-stored">
                {t("alerts.secretStored")}
              </Button>
            </div>
          </>
        ) : null}
      </Dialog>
      <Dialog
        open={removing !== null}
        title={t("alerts.webhookRemoveTitle")}
        onClose={() => setRemoving(null)}
        testId="webhook-remove-dialog"
      >
        {removing ? (
          <>
            <p className="text-sm text-muted">{t("alerts.webhookRemoveLead", { target: removing.url })}</p>
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setRemoving(null)}>{t("common.cancel")}</Button>
              <Button
                variant="danger"
                onClick={() => {
                  const target = removing;
                  setRemoving(null);
                  void run(`remove:${target.id}`, async () => {
                    await api.alerts.webhooks.remove(target.id);
                    toast("ok", t("alerts.webhookRemoved"));
                  });
                }}
                data-testid="webhook-remove-confirm"
              >
                {t("common.remove")}
              </Button>
            </div>
          </>
        ) : null}
      </Dialog>
    </>
  );
}

function Deliveries() {
  const { t, time, label } = useApp();
  const [filters, setFilters] = useUrlFilters(ALERT_FILTERS);
  const cursor = useCursor(filters.after, (after) => setFilters({ after }));
  const state = useResource(
    `alert-deliveries:${filters.channel}:${filters.delivery}:${filters.after}`,
    (signal) =>
      api.alerts.deliveries(
        { channel: filters.channel, state: filters.delivery, after: filters.after, limit: PAGE },
        signal,
      ),
  );
  function choose(patch: Partial<typeof filters>) {
    cursor.reset();
    setFilters({ ...patch, after: "" });
  }
  const columns: Column<AlertDelivery>[] = [
    {
      id: "created",
      header: t("events.time"),
      cell: (row) => <span className="tabular">{time(row.created_at)}</span>,
    },
    { id: "channel", header: t("alerts.channel"), cell: (row) => label("alertChannel", row.channel) },
    { id: "event", header: t("alerts.notice"), cell: (row) => label("alertEvent", row.event) },
    {
      id: "state",
      header: t("connector.state"),
      cell: (row) => (
        <StateBadge
          state={
            row.state === "delivered"
              ? "allow"
              : row.state === "queued" || row.state === "sending"
                ? "info"
                : "review"
          }
          testId="delivery-state"
        >
          {label("deliveryState", row.state)}
        </StateBadge>
      ),
    },
    { id: "attempts", header: t("target.attempts"), align: "end", cell: (row) => row.attempts },
    {
      id: "result",
      header: t("alerts.result"),
      mono: true,
      cell: (row) => [row.status_class, row.error_class].filter(Boolean).join(" · ") || t("common.none"),
    },
    { id: "duration", header: t("ai.latency"), align: "end", cell: (row) => `${row.duration_ms} ms` },
    {
      id: "endpoint",
      header: t("alerts.endpoint"),
      mono: true,
      cell: (row) => row.endpoint_id ?? t("common.none"),
    },
  ];
  return (
    <>
      <FieldRow className="sm:grid-cols-3">
        <SelectField
          label={t("alerts.channel")}
          value={filters.channel}
          onChange={(event) => choose({ channel: event.target.value })}
          testId="deliveries-channel"
        >
          <option value="">{t("common.all")}</option>
          {DELIVERY_CHANNELS.map((item) => (
            <option key={item} value={item}>
              {label("alertChannel", item)}
            </option>
          ))}
        </SelectField>
        <SelectField
          label={t("connector.state")}
          value={filters.delivery}
          onChange={(event) => choose({ delivery: event.target.value })}
          testId="deliveries-state"
        >
          <option value="">{t("common.all")}</option>
          {DELIVERY_STATES.map((item) => (
            <option key={item} value={item}>
              {label("deliveryState", item)}
            </option>
          ))}
        </SelectField>
      </FieldRow>
      <ResourceView
        state={state}
        rows={5}
        isEmpty={(data) => data.length === 0}
        empty={<EmptyState title={t("alerts.deliveriesEmpty")} testId="deliveries-empty" />}
      >
        {(data) => (
          <>
            <DataTable
              label={t("alerts.tab.deliveries")}
              columns={columns}
              rows={data}
              rowKey={(row) => row.id}
              testId="deliveries-table"
            />
            <Pagination
              label={t("alerts.deliveryPages")}
              summary={t("events.count", { n: data.length })}
              onPrevious={cursor.previous}
              onNext={cursor.next(nextAfter(data, PAGE))}
            />
          </>
        )}
      </ResourceView>
    </>
  );
}

export function Alerts() {
  const { t } = useApp();
  const { org } = useSession();
  const [filters, setFilters] = useUrlFilters(ALERT_FILTERS);
  const tab: TabId = TABS.find((item) => item === filters.tab) ?? "alerts";
  const manage = can(org, "org.update");
  return (
    <Screen crumb="nav.alerts" title={t("alerts.title")} lead={t("alerts.lead")}>
      {can(org, "audit.read") ? (
        <>
          {manage ? null : (
            <Notice tone="info" title={t("ai.readOnlyTitle")} testId="alerts-read-only">
              {t("alerts.readOnlyLead")}
            </Notice>
          )}
          <Tabs
            label={t("alerts.title")}
            base="alerts"
            tabs={TABS.map((id) => ({ id, label: t(`alerts.tab.${id}`) }))}
            value={tab}
            onChange={(next) =>
              setFilters({
                tab: next === "alerts" ? "" : next,
                after: "",
                state: "",
                severity: "",
                kind: "",
                channel: "",
                delivery: "",
              })
            }
          />
          <TabPanel base="alerts" id={tab}>
            {tab === "alerts" ? <AlertList manage={manage} /> : null}
            {tab === "rules" ? <RulesPanel manage={manage} /> : null}
            {tab === "webhooks" ? <Webhooks manage={manage} /> : null}
            {tab === "deliveries" ? <Deliveries /> : null}
          </TabPanel>
        </>
      ) : (
        <ForbiddenState />
      )}
    </Screen>
  );
}
