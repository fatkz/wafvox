"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { Checkbox, DataTable, EmptyState, ExternalLink, Pagination } from "@/components/kit";
import { Quality } from "@/components/workspace/quality";
import { StatTile, StateBadge, Switch } from "@/components/kit";
import type { Column, DecisionState } from "@/components/kit";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  Card,
  ErrorNotice,
  Fact,
  Facts,
  FieldRow,
  LinkButton,
  Notice,
  SelectField,
  TextField,
} from "@/components/ui";
import { ProviderConnections } from "@/components/workspace/ai-connection";
import { ProviderStart } from "@/components/workspace/ai-start";
import { ResourceView, useCursor, useResource, useUrlFilters } from "@/components/workspace/context";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import { TEST_OUTCOMES } from "@/lib/api/provider";
import type { AiSample, AiSettings, AiSettingsUpdate, AiStatus, AiTestResult } from "@/lib/api/types";
import type { FilterSchema } from "@/lib/filters";
import type { Key } from "@/lib/i18n/index";
import { can } from "@/lib/permissions";

export const PROVIDER_LINKS: readonly { href: string; label: Key; testId: string }[] = [
  { href: "https://console.celeris.ai/", label: "ai.link.console", testId: "ai-link-console" },
  {
    href: "https://console.celeris.ai/settings/billing",
    label: "ai.link.billing",
    testId: "ai-link-billing",
  },
  { href: "https://docs.celeris.ai/quickstart", label: "ai.link.quickstart", testId: "ai-link-quickstart" },
  { href: "https://celeris.ai/privacy", label: "ai.link.privacy", testId: "ai-link-privacy" },
];

const PROVIDERS = ["local", "celeris", "openai_compatible"] as const;
const SAMPLE_STATES = [
  "queued",
  "reviewing",
  "reviewed",
  "failed",
  "expired",
  "skipped_budget",
  "skipped_provider",
] as const;

const SAMPLE_FILTERS = {
  state: { kind: "enum", values: SAMPLE_STATES },
  after: { kind: "text", pattern: /^[A-Za-z0-9._:~-]+$/, max: 120 },
} as const satisfies FilterSchema;

const CONNECTIONS: Record<string, DecisionState> = {
  ready: "allow",
  local: "neutral",
  disabled: "neutral",
  unauthorized: "block",
  payment_required: "review",
  rate_limited: "review",
  unavailable: "review",
};

const SAMPLING_FIELDS = ["random_per_million", "uncertain_per_million", "per_minute", "queue"] as const;
const LIMIT_FIELDS = ["timeout_seconds", "calls_per_minute", "intake_per_minute", "queue"] as const;
const PAGE = 25;

export function scoreText(scores: Record<string, number> | null): string {
  return Object.entries(scores ?? {})
    .map(([name, value]) => `${name} ${value.toFixed(2)}`)
    .join(" · ");
}

function StatusPanel(props: { status: AiStatus }) {
  const { t, time, label } = useApp();
  const { status } = props;
  const reviews = Object.entries(status.reviews ?? {});
  return (
    <div className="flex flex-col gap-4" data-testid="ai-status">
      <Facts>
        <Fact label={t("connector.provider")} testId="ai-status-provider">
          {label("aiProvider", status.provider)}
        </Fact>
        <Fact label={t("ai.connection")}>
          <StateBadge state={CONNECTIONS[status.connection] ?? "neutral"} testId="ai-connection">
            {label("aiConnection", status.connection)}
          </StateBadge>
        </Fact>
        <Fact label={t("ai.keyInstalled")} testId="ai-key">
          {status.key_installed ? t("common.yes") : t("common.no")}
        </Fact>
        <Fact label={t("status.depth")}>{status.queue_depth}</Fact>
        <Fact label={t("ai.lastError")}>
          {status.last_error_class ? (
            <span className="flex flex-col">
              <code className="text-xs">{status.last_error_class}</code>
              <span className="tabular text-xs text-muted">{time(status.last_error_at)}</span>
            </span>
          ) : (
            t("common.none")
          )}
        </Fact>
        {status.paused_until ? <Fact label={t("ai.pausedUntil")}>{time(status.paused_until)}</Fact> : null}
      </Facts>
      <div>
        <p className="mb-2 text-xs font-medium text-muted">{t("ai.month", { month: status.month })}</p>
        <dl className="grid grid-cols-2 divide-x divide-y divide-line rounded-lg border border-line lg:grid-cols-4 lg:divide-y-0">
          <StatTile
            label={t("ai.spent")}
            value={status.spent}
            unit="USD"
            hint={t("ai.spentHint")}
            testId="ai-spent"
          />
          <StatTile
            label={t("ai.unreconciled")}
            value={status.unreconciled}
            unit="USD"
            hint={t("ai.estimateHint")}
            testId="ai-unreconciled"
          />
          <StatTile
            label={t("ai.reserved")}
            value={status.reserved}
            unit="USD"
            hint={t("ai.estimateHint")}
            testId="ai-reserved"
          />
          <StatTile label={t("ai.cap")} value={status.cap} unit="USD" testId="ai-cap" />
        </dl>
      </div>
      {reviews.length > 0 ? (
        <ul className="flex flex-wrap gap-x-5 gap-y-1 text-sm text-fg" aria-label={t("ai.reviewCounts")}>
          {reviews.map(([state, count]) => (
            <li key={state} className="flex items-baseline gap-1.5">
              <span className="text-muted">{label("aiSampleState", state)}</span>
              <span className="tabular font-medium">{count}</span>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function formOf(settings: AiSettings) {
  return {
    provider: settings.provider,
    external_calls: settings.external_calls,
    privacy_confirmed: settings.privacy_confirmed,
    draft_assist: settings.draft_assist,
    traffic_review: settings.traffic_review,
    monthly_cap: settings.monthly_cap,
    sampling_enabled: settings.sampling.enabled,
    sampling: Object.fromEntries(SAMPLING_FIELDS.map((key) => [key, String(settings.sampling[key])])),
    limits: Object.fromEntries(LIMIT_FIELDS.map((key) => [key, String(settings.limits[key])])),
    acknowledged: false,
  };
}

function whole(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "", 10);
  return Number.isNaN(parsed) ? -1 : parsed;
}

function SettingsForm(props: {
  settings: AiSettings;
  editable: boolean;
  onSaved: (next: AiSettings) => void;
}) {
  const { t, time, label } = useApp();
  const toast = useToast();
  const { settings, editable } = props;
  const [form, setForm] = useState(() => formOf(settings));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const set = (patch: Partial<typeof form>) => setForm((current) => ({ ...current, ...patch }));
  const needsAcknowledgement =
    (form.external_calls && !settings.external_calls) ||
    (form.provider !== "local" && form.provider !== settings.provider);
  const needsDeclaration =
    form.provider !== "local" && (form.provider !== settings.provider || !settings.privacy_confirmed);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    const body: AiSettingsUpdate = {
      provider: form.provider,
      external_calls: form.external_calls,
      privacy_confirmed: form.privacy_confirmed,
      draft_assist: form.draft_assist,
      traffic_review: form.traffic_review,
      monthly_cap: form.monthly_cap.trim(),
      sampling: {
        enabled: form.sampling_enabled,
        random_per_million: whole(form.sampling.random_per_million),
        uncertain_per_million: whole(form.sampling.uncertain_per_million),
        per_minute: whole(form.sampling.per_minute),
        queue: whole(form.sampling.queue),
      },
      limits: {
        timeout_seconds: whole(form.limits.timeout_seconds),
        calls_per_minute: whole(form.limits.calls_per_minute),
        intake_per_minute: whole(form.limits.intake_per_minute),
        queue: whole(form.limits.queue),
      },
    };
    if (form.acknowledged) {
      body.acknowledgement = settings.required_acknowledgement;
    }
    try {
      const saved = await api.ai.saveSettings(body);
      setForm(formOf(saved));
      toast("ok", t("ai.saved"));
      props.onSaved(saved);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-5" data-testid="ai-settings-form">
      {editable ? null : (
        <Notice tone="info" title={t("ai.readOnlyTitle")} testId="ai-read-only">
          {t("ai.readOnlyLead")}
        </Notice>
      )}
      <ErrorNotice error={error} testId="ai-settings-error" />
      <fieldset disabled={!editable} className="flex flex-col gap-4">
        <legend className="mb-2 text-sm font-semibold text-fg">{t("ai.providerLegend")}</legend>
        <FieldRow gap="wide" className="md:grid-cols-2">
          <SelectField
            label={t("connector.provider")}
            hint={form.provider !== "local" && !settings.key_installed ? t("ai.keyAbsent") : undefined}
            value={form.provider}
            onChange={(event) =>
              set({
                provider: event.target.value,
                privacy_confirmed:
                  event.target.value === "local" || event.target.value === settings.provider
                    ? settings.privacy_confirmed
                    : false,
              })
            }
            testId="ai-provider"
          >
            {PROVIDERS.map((provider) => (
              <option key={provider} value={provider}>
                {label("aiProvider", provider)}
              </option>
            ))}
          </SelectField>
          <TextField
            label={t("ai.monthlyCap")}
            hint={t("ai.monthlyCapHint")}
            value={form.monthly_cap}
            inputMode="decimal"
            maxLength={16}
            onChange={(event) => set({ monthly_cap: event.target.value })}
            testId="ai-monthly-cap"
          />
        </FieldRow>
        <Switch
          checked={form.external_calls}
          disabled={!editable}
          label={t("ai.externalCalls")}
          onChange={(next) => set({ external_calls: next, acknowledged: false })}
          testId="ai-external-calls"
        />
        {needsAcknowledgement ? (
          <div className="rounded-lg border border-warn-fg bg-warn-bg px-3 py-2 text-warn-fg">
            <Checkbox
              checked={form.acknowledged}
              onChange={(next) => set({ acknowledged: next })}
              label={<span className="text-warn-fg">{t("ai.acknowledge")}</span>}
              testId="ai-acknowledge"
            />
          </div>
        ) : null}
        {needsDeclaration ? (
          <Notice tone="warn" title={t("ai.privacyAgainTitle")} testId="ai-privacy-again">
            {t(form.provider === settings.provider ? "ai.privacyWithdrawn" : "ai.privacyOtherReceiver")}
          </Notice>
        ) : null}
        <Checkbox
          checked={form.privacy_confirmed}
          disabled={!editable}
          onChange={(next) => set({ privacy_confirmed: next })}
          label={t("ai.privacyConfirm")}
          testId="ai-privacy"
        />
        <p className="max-w-3xl text-xs text-muted" data-testid="ai-privacy-note">
          {settings.privacy_confirmed && settings.privacy_confirmed_at
            ? t("ai.privacyDeclared", {
                by: settings.privacy_confirmed_by ?? t("common.none"),
                at: time(settings.privacy_confirmed_at),
              })
            : t("ai.privacyUndeclared")}
        </p>
      </fieldset>
      <fieldset disabled={!editable} className="flex flex-col gap-3">
        <legend className="mb-2 text-sm font-semibold text-fg">{t("ai.usesLegend")}</legend>
        <Switch
          checked={form.draft_assist}
          disabled={!editable}
          label={t("ai.draftAssist")}
          onChange={(next) => set({ draft_assist: next })}
          testId="ai-draft-assist"
        />
        <Switch
          checked={form.traffic_review}
          disabled={!editable}
          label={t("ai.trafficReview")}
          onChange={(next) => set({ traffic_review: next })}
          testId="ai-traffic-review"
        />
      </fieldset>
      <fieldset disabled={!editable} className="flex flex-col gap-3">
        <legend className="mb-2 text-sm font-semibold text-fg">{t("ai.samplingLegend")}</legend>
        <Switch
          checked={form.sampling_enabled}
          disabled={!editable}
          label={t("ai.samplingEnabled")}
          onChange={(next) => set({ sampling_enabled: next })}
          testId="ai-sampling-enabled"
        />
        <FieldRow gap="wide" className="sm:grid-cols-2 lg:grid-cols-4">
          {SAMPLING_FIELDS.map((key) => (
            <TextField
              key={key}
              label={t(`ai.sampling.${key}`)}
              type="number"
              min={0}
              value={form.sampling[key] ?? ""}
              onChange={(event) => set({ sampling: { ...form.sampling, [key]: event.target.value } })}
              testId={`ai-sampling-${key}`}
            />
          ))}
        </FieldRow>
      </fieldset>
      <fieldset disabled={!editable} className="flex flex-col gap-3">
        <legend className="mb-2 text-sm font-semibold text-fg">{t("ai.limitsLegend")}</legend>
        <FieldRow gap="wide" className="sm:grid-cols-2 lg:grid-cols-4">
          {LIMIT_FIELDS.map((key) => (
            <TextField
              key={key}
              label={t(`ai.limits.${key}`)}
              type="number"
              min={0}
              value={form.limits[key] ?? ""}
              onChange={(event) => set({ limits: { ...form.limits, [key]: event.target.value } })}
              testId={`ai-limits-${key}`}
            />
          ))}
        </FieldRow>
      </fieldset>
      {editable ? (
        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="submit"
            variant="primary"
            busy={busy}
            disabled={needsAcknowledgement && !form.acknowledged}
            data-testid="ai-save"
          >
            {t("common.save")}
          </Button>
          <p className="tabular text-xs text-muted">
            {t("ai.revision", { n: settings.revision, at: time(settings.updated_at) })}
          </p>
        </div>
      ) : null}
    </form>
  );
}

function ProviderTest() {
  const { t, label } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [result, setResult] = useState<AiTestResult | null>(null);
  async function run() {
    setBusy(true);
    setError(undefined);
    try {
      setResult(await api.ai.test());
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="flex flex-col gap-3">
      <p className="max-w-3xl text-sm text-muted">{t("ai.testLead")}</p>
      <div>
        <Button busy={busy} onClick={() => void run()} data-testid="ai-test">
          {t("ai.test")}
        </Button>
      </div>
      <ErrorNotice error={error} testId="ai-test-error" />
      {result ? (
        <div role="status" data-testid="ai-test-result">
          <Facts>
            <Fact label={t("ai.outcome")} testId="ai-test-outcome">
              <code className="text-xs">{result.outcome}</code>
            </Fact>
            <Fact label={t("ai.connection")}>{label("aiConnection", result.connection)}</Fact>
            <Fact label={t("ai.model")}>
              <code className="text-xs">{result.model || t("common.none")}</code>
            </Fact>
            <Fact label={t("ai.latency")}>{`${result.latency_ms} ms`}</Fact>
          </Facts>
          {(TEST_OUTCOMES as readonly string[]).includes(result.outcome) ? (
            <p className="mt-2 text-sm text-fg" data-testid="ai-test-meaning">
              {label("aiOutcome", result.outcome)}
            </p>
          ) : null}
          {result.note ? <p className="mt-2 text-xs text-muted">{result.note}</p> : null}
        </div>
      ) : null}
    </div>
  );
}

function Samples() {
  const { t, time, label } = useApp();
  const [filters, setFilters] = useUrlFilters(SAMPLE_FILTERS);
  const cursor = useCursor(filters.after, (after) => setFilters({ after }));
  const state = useResource(`ai-samples:${filters.state}:${filters.after}`, (signal) =>
    api.ai.samples({ state: filters.state, after: filters.after, limit: PAGE }, signal),
  );
  const columns: Column<AiSample>[] = [
    {
      id: "at",
      header: t("events.time"),
      cell: (row) => <span className="tabular">{time(row.received_at)}</span>,
    },
    { id: "route", header: t("events.route"), mono: true, cell: (row) => row.route_id },
    {
      id: "field",
      header: t("events.field"),
      mono: true,
      cell: (row) => `${row.field.location}.${row.field.name}`,
    },
    { id: "trigger", header: t("ai.trigger"), cell: (row) => label("aiTrigger", row.trigger) },
    {
      id: "state",
      header: t("connector.state"),
      cell: (row) => (
        <StateBadge
          state={row.state === "reviewed" ? "allow" : row.state === "failed" ? "block" : "neutral"}
          testId="sample-state"
        >
          {label("aiSampleState", row.state)}
        </StateBadge>
      ),
    },
    {
      id: "score",
      header: t("ai.score"),
      mono: true,
      cell: (row) => scoreText(row.scores) || t("common.none"),
    },
    {
      id: "excerpt",
      header: t("ai.excerpt"),
      cell: (row) => (
        <code className="block max-w-xs truncate text-xs" title={t("ai.maskedExcerpt")}>
          {row.excerpt}
        </code>
      ),
    },
  ];
  return (
    <>
      <div className="w-56 max-w-full">
        <SelectField
          label={t("connector.state")}
          value={filters.state}
          onChange={(event) => {
            cursor.reset();
            setFilters({ state: event.target.value, after: "" });
          }}
          testId="samples-state"
        >
          <option value="">{t("common.all")}</option>
          {SAMPLE_STATES.map((item) => (
            <option key={item} value={item}>
              {label("aiSampleState", item)}
            </option>
          ))}
        </SelectField>
      </div>
      <ResourceView
        state={state}
        rows={4}
        isEmpty={(data) => (data.items ?? []).length === 0}
        empty={
          <EmptyState title={t("ai.samplesEmpty")} lead={t("ai.samplesEmptyLead")} testId="samples-empty" />
        }
      >
        {(data) => (
          <>
            <DataTable
              label={t("ai.samples")}
              columns={columns}
              rows={data.items ?? []}
              rowKey={(row) => row.id}
              testId="samples-table"
            />
            {data.note ? <p className="max-w-3xl text-xs text-muted">{data.note}</p> : null}
            <Pagination
              label={t("ai.samplePages")}
              summary={t("events.count", { n: (data.items ?? []).length })}
              onPrevious={cursor.previous}
              onNext={cursor.next(data.next)}
            />
          </>
        )}
      </ResourceView>
    </>
  );
}

export function AiReview() {
  const { t } = useApp();
  const { org } = useSession();
  const orgId = org?.organization_id ?? null;
  const editable = can(org, "org.update");
  const settings = useResource(orgId === null ? null : `ai-settings:${orgId}`, (signal) =>
    api.ai.settings(signal),
  );
  const status = useResource(
    orgId === null ? null : `ai-status:${orgId}`,
    (signal) => api.ai.status(signal),
    {
      live: true,
    },
  );
  const [connectionChanges, setConnectionChanges] = useState(0);
  const fresh =
    settings.data !== undefined &&
    settings.data.provider === "local" &&
    !settings.data.external_calls &&
    Number(settings.data.monthly_cap) === 0;
  return (
    <Screen
      crumb="nav.ai"
      title={t("ai.title")}
      lead={t("ai.lead")}
      actions={
        <LinkButton href="/app/ai/recommendations" variant="primary" testId="ai-open-recommendations">
          {t("nav.recommendations")}
        </LinkButton>
      }
    >
      {fresh ? (
        <Notice tone="ok" title={t("ai.firstTitle")} testId="ai-first-install">
          {t("ai.firstLead")}
        </Notice>
      ) : null}
      <Notice tone="info" title={t("ai.boundaryTitle")} testId="ai-boundary">
        <p>{t("ai.boundaryLead")}</p>
        <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-1">
          {PROVIDER_LINKS.map((link) => (
            <li key={link.href}>
              <ExternalLink href={link.href} testId={link.testId}>
                {t(link.label)}
              </ExternalLink>
            </li>
          ))}
        </ul>
      </Notice>
      <Card>
        <h2 className="mb-3 text-sm font-semibold text-fg">{t("ai.statusTitle")}</h2>
        <ResourceView state={status} rows={3}>
          {(data) => <StatusPanel status={data} />}
        </ResourceView>
      </Card>
      <Card testId="ai-connection-card">
        <h2 className="mb-3 text-sm font-semibold text-fg">{t("ai.connection.title")}</h2>
        <ProviderConnections
          key={settings.data?.revision ?? 0}
          orgId={orgId}
          onChanged={() => {
            setConnectionChanges((count) => count + 1);
            settings.reload();
            status.reload();
          }}
        />
        {editable && settings.data !== undefined ? (
          <div className="mt-4">
            <ProviderStart
              key={connectionChanges}
              orgId={orgId}
              settings={settings.data}
              onStarted={(next) => {
                settings.replace(next);
                status.reload();
              }}
            />
          </div>
        ) : null}
      </Card>
      <Card>
        <h2 className="mb-3 text-sm font-semibold text-fg">{t("ai.settingsTitle")}</h2>
        <ResourceView state={settings} rows={6}>
          {(data) => (
            <SettingsForm
              key={data.revision}
              settings={data}
              editable={editable}
              onSaved={(next) => {
                settings.replace(next);
                status.reload();
              }}
            />
          )}
        </ResourceView>
      </Card>
      {editable ? (
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-fg">{t("ai.testTitle")}</h2>
          <ProviderTest />
        </Card>
      ) : null}
      <h2 className="text-sm font-semibold text-fg">{t("ai.samples")}</h2>
      <p className="max-w-3xl text-sm text-muted">{t("ai.samplesLead")}</p>
      <Samples />
      <Quality />
    </Screen>
  );
}
