"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { DataTable, Drawer, EmptyState, StateBadge, Switch, TabPanel, Tabs } from "@/components/kit";
import type { Column, DecisionState } from "@/components/kit";
import { useReauth } from "@/components/reauth";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import { LearningState } from "@/components/workspace/learning";
import { useToast } from "@/components/toast";
import { Button, Card, CodeBlock, Dialog, ErrorNotice, Fact, Facts, Notice } from "@/components/ui";
import { FieldAction, FieldRow, TextAreaField, TextField } from "@/components/ui";
import { AssistForm, constraintParts, probeFor, probeLine } from "@/components/workspace/assist";
import { StreamNote } from "@/components/workspace/stream-note";
import { ModelInputFields } from "@/components/workspace/model-input";
import { RateLimitField } from "@/components/workspace/rate-limit-field";
import { ResourceView, useResource, useUrlDraft, useUrlFilters } from "@/components/workspace/context";
import { Screen } from "@/components/workspace/shell";
import { PublishImpact } from "@/components/workspace/publish-impact";
import { Promote } from "@/components/workspace/promote";
import { RouteBulk, selectionColumn } from "@/components/workspace/route-bulk";
import { TryRequest } from "@/components/workspace/try-request";
import { OpenApiTools } from "@/components/workspace/openapi-import";
import { api } from "@/lib/api/browser";
import type {
  PolicyDraft,
  PolicyParam,
  PolicyRoute,
  PolicyTestSummary,
  PolicyVersion,
} from "@/lib/api/types";
import type { RolloutAgent, RolloutStatus, Simulated } from "@/lib/api/types";
import { REASON_MAX, REASON_MIN, isReason } from "@/lib/api/validate";
import type { FilterSchema } from "@/lib/filters";
import { can } from "@/lib/permissions";

const VIEWS = ["routes", "versions", "try"] as const;

const ENDPOINT_FILTERS = {
  view: { kind: "enum", values: VIEWS },
  q: { kind: "text", pattern: /^[A-Za-z0-9 ._~/{}-]+$/, max: 100 },
  route: { kind: "text", pattern: /^[A-Za-z0-9._~-]+$/, max: 100 },
} as const satisfies FilterSchema;

type VersionAction = "test" | "observe" | "approve" | "canary" | "full" | "cancel";

const VERSION_ACTIONS: Record<string, readonly VersionAction[]> = {
  built: ["test"],
  tested: ["observe", "approve", "canary", "full"],
  observing: ["approve", "cancel"],
  approved: ["canary", "full"],
  canary: ["full", "cancel"],
};

const VERSION_STATES: Record<string, DecisionState> = {
  active: "allow",
  canary: "review",
  observing: "observe",
  failed: "block",
  approved: "info",
  tested: "info",
};

const ACTION_PERMISSION = {
  test: "policy.write",
  observe: "policy.publish",
  approve: "policy.approve",
  canary: "policy.publish",
  full: "policy.publish",
  cancel: "policy.publish",
} as const;

interface ParamRow {
  key: string;
  location: string;
  param: PolicyParam;
}

function paramRows(route: PolicyRoute): ParamRow[] {
  const from = (location: string, params: PolicyParam[] | null | undefined) =>
    (params ?? []).map((param) => ({ key: `${location}.${param.name}`, location, param }));
  return [
    ...from("path", route.path_params),
    ...from("query", route.query),
    ...from("header", route.headers),
    ...from("body", route.body?.fields),
  ];
}

function RouteDetail(props: {
  site: string;
  draft: PolicyDraft;
  route: PolicyRoute;
  editable: boolean;
  onChanged: () => void;
  onDeleted: () => void;
}) {
  const { t, label } = useApp();
  const toast = useToast();
  const { route } = props;
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const [sample, setSample] = useState<Simulated | null>(null);
  const [confirming, setConfirming] = useState(false);
  const probe = probeFor(route);

  async function run(name: string, action: () => Promise<void>) {
    setBusy(name);
    setError(undefined);
    try {
      await action();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }

  const columns: Column<ParamRow>[] = [
    { id: "field", header: t("events.field"), mono: true, cell: (row) => row.key },
    { id: "type", header: t("endpoints.type"), cell: (row) => row.param.type },
    {
      id: "required",
      header: t("endpoints.required"),
      cell: (row) => (row.param.required ? t("common.yes") : t("common.no")),
    },
    {
      id: "constraints",
      header: t("endpoints.constraints"),
      mono: true,
      cell: (row) => {
        const parts = constraintParts(row.param);
        return parts.length === 0
          ? t("common.none")
          : parts.map((part) => (
              <span key={part} className="block max-w-56 break-all">
                {part}
              </span>
            ));
      },
    },
  ];
  const rows = paramRows(route);
  return (
    <>
      <ErrorNotice error={error} testId="route-error" />
      <Facts>
        <Fact label={t("endpoints.routeId")}>
          <code className="text-xs">{route.id}</code>
        </Fact>
        <Fact label={t("events.route")}>
          <code className="text-xs break-all">{`${route.method} ${route.path}`}</code>
        </Fact>
        <Fact label={t("events.mode")}>
          <StateBadge state={route.mode === "observe" ? "observe" : "neutral"} testId="route-mode">
            {label("routeMode", route.mode)}
          </StateBadge>
        </Fact>
        <Fact label={t("endpoints.additionalQuery")}>{label("additionalQuery", route.additional_query)}</Fact>
      </Facts>
      {route.description ? <p className="text-sm text-muted">{route.description}</p> : null}
      <StreamNote stream={route.stream} />
      <RateLimitField
        site={props.site}
        draft={props.draft}
        route={route}
        editable={props.editable}
        onChanged={props.onChanged}
      />
      {rows.length === 0 ? (
        <p className="text-sm text-muted">{t("endpoints.noFields")}</p>
      ) : (
        <DataTable
          label={t("endpoints.fields")}
          columns={columns}
          rows={rows}
          rowKey={(row) => row.key}
          testId="route-fields"
        />
      )}
      {(route.response?.fields ?? []).length > 0 ? (
        <CodeBlock label={t("endpoints.responseFields")}>
          {(route.response?.fields ?? []).join("\n")}
        </CodeBlock>
      ) : null}
      <ModelInputFields
        site={props.site}
        draft={props.draft}
        route={route}
        editable={props.editable}
        onChanged={props.onChanged}
      />
      {props.editable ? (
        <div className="flex flex-col gap-2 rounded-lg border border-line p-3">
          <Switch
            checked={route.mode === "observe"}
            disabled={busy !== ""}
            label={t("endpoints.observeSwitch")}
            onChange={(observe) =>
              void run("mode", async () => {
                await api.policy.putRoute(props.site, props.draft.revision, {
                  ...route,
                  mode: observe ? "observe" : "enforce",
                });
                toast("ok", t("endpoints.modeSaved"));
                props.onChanged();
              })
            }
            testId="route-observe"
          />
          <p className="text-xs text-muted">{t("endpoints.observeHint")}</p>
        </div>
      ) : null}
      <div className="flex flex-col gap-2">
        <h3 className="text-sm font-semibold text-fg">{t("endpoints.sampleTitle")}</h3>
        <CodeBlock label={t("onboarding.sample.request")}>{probeLine(probe)}</CodeBlock>
        <div>
          <Button
            busy={busy === "sample"}
            onClick={() =>
              void run("sample", async () => {
                setSample((await api.policy.simulate(props.site, [probe]))[0] ?? null);
              })
            }
            data-testid="route-sample"
          >
            {t("endpoints.sampleRun")}
          </Button>
        </div>
        {sample?.draft && props.editable ? (
          <div className="flex flex-wrap items-center gap-3">
            <Button
              busy={busy === "test"}
              onClick={() =>
                void run("test", async () => {
                  const expected = sample.draft?.action === "allow" ? "allow" : "block";
                  await api.policy.putTest(props.site, `route-${route.id}`.slice(0, 60), probe, expected);
                  toast("ok", t("endpoints.testSaved"));
                })
              }
              data-testid="route-save-test"
            >
              {t("endpoints.testSave")}
            </Button>
            <span className="text-xs text-muted">{t("endpoints.testSaveHint")}</span>
          </div>
        ) : null}
        {sample ? (
          <Facts>
            <Fact label={t("endpoints.sampleDraft")} testId="sample-draft">
              {sample.draft
                ? `${label("eventAction", sample.draft.action)} · ${sample.draft.reason_code || t("common.none")}`
                : t("common.none")}
            </Fact>
            <Fact label={t("endpoints.sampleActive")}>
              {sample.active
                ? `${label("eventAction", sample.active.action)} · ${sample.active.reason_code || t("common.none")}`
                : t("endpoints.noActive")}
            </Fact>
            <Fact label={t("endpoints.sampleChanged")}>
              <StateBadge state={sample.changed ? "review" : "neutral"}>
                {sample.changed ? t("common.yes") : t("common.no")}
              </StateBadge>
            </Fact>
          </Facts>
        ) : null}
      </div>
      {props.editable ? (
        <div>
          <Button variant="danger" onClick={() => setConfirming(true)} data-testid="route-delete">
            {t("endpoints.delete")}
          </Button>
        </div>
      ) : null}
      <Dialog
        open={confirming}
        title={t("endpoints.deleteTitle")}
        onClose={() => setConfirming(false)}
        testId="route-delete-dialog"
      >
        <p className="text-sm text-muted">{t("endpoints.deleteLead", { id: route.id })}</p>
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={() => setConfirming(false)}>{t("common.cancel")}</Button>
          <Button
            variant="danger"
            busy={busy === "delete"}
            onClick={() =>
              void run("delete", async () => {
                await api.policy.deleteRoute(props.site, props.draft.revision, route.id);
                setConfirming(false);
                toast("ok", t("endpoints.deleted"));
                props.onDeleted();
              })
            }
            data-testid="route-delete-confirm"
          >
            {t("endpoints.delete")}
          </Button>
        </div>
      </Dialog>
    </>
  );
}

function Routes(props: { site: string; draft: PolicyDraft; onChanged: () => void }) {
  const { t, time, label } = useApp();
  const { org } = useSession();
  const [filters, setFilters] = useUrlFilters(ENDPOINT_FILTERS);
  const { text: fields, edit, commit } = useUrlDraft({ q: filters.q });
  const [adding, setAdding] = useState(false);
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const editable = can(org, "policy.write");
  const text = fields.q;
  const needle = filters.q.toLowerCase();
  const routes = (props.draft.routes ?? []).filter(
    (route) => needle === "" || `${route.method} ${route.path} ${route.id}`.toLowerCase().includes(needle),
  );
  const selected = (props.draft.routes ?? []).find((route) => route.id === filters.route) ?? null;

  function submit(event: FormEvent) {
    event.preventDefault();
    commit({ q: text.trim() });
    setFilters({ q: text.trim() });
  }

  const columns: Column<PolicyRoute>[] = [
    { id: "method", header: t("scope.method"), mono: true, cell: (row) => row.method },
    {
      id: "path",
      header: t("scope.path"),
      cell: (row) => (
        <button
          type="button"
          onClick={() => setFilters({ route: row.id })}
          className="min-h-6 text-left font-mono text-xs font-medium text-link underline underline-offset-2"
          data-testid="route-open"
        >
          {row.path}
        </button>
      ),
    },
    { id: "id", header: t("endpoints.routeId"), mono: true, cell: (row) => row.id },
    {
      id: "mode",
      header: t("events.mode"),
      cell: (row) => (
        <StateBadge state={row.mode === "observe" ? "observe" : "neutral"}>
          {label("routeMode", row.mode)}
        </StateBadge>
      ),
    },
    { id: "fields", header: t("endpoints.fields"), align: "end", cell: (row) => paramRows(row).length },
  ];
  const table = editable
    ? [
        selectionColumn(
          (id) => t("endpoints.bulk.selectRoute", { id }),
          t("endpoints.bulk.select"),
          checked,
          setChecked,
        ),
        ...columns,
      ]
    : columns;

  return (
    <>
      <form onSubmit={submit} noValidate data-testid="route-search">
        <FieldRow className="sm:grid-cols-[minmax(0,16rem)_auto_minmax(0,1fr)]">
          <TextField
            label={t("endpoints.search")}
            value={text}
            maxLength={100}
            spellCheck={false}
            onChange={(event) => edit({ q: event.target.value })}
            testId="route-query"
          />
          <FieldAction>
            <Button type="submit" data-testid="route-search-submit">
              {t("common.search")}
            </Button>
          </FieldAction>
          {editable ? (
            <FieldAction className="sm:justify-end">
              <Button variant="primary" onClick={() => setAdding(true)} data-testid="route-add">
                {t("endpoints.add")}
              </Button>
            </FieldAction>
          ) : null}
        </FieldRow>
      </form>
      <p className="tabular text-xs text-muted" data-testid="draft-revision">
        {t("endpoints.draftInfo", { revision: props.draft.revision, at: time(props.draft.updated_at) })}
      </p>
      <OpenApiTools site={props.site} draft={props.draft} onChanged={props.onChanged} />
      {editable && (props.draft.routes ?? []).length > 0 ? (
        <RouteBulk
          site={props.site}
          draft={props.draft}
          visible={routes}
          checked={checked}
          onCheck={setChecked}
          onChanged={props.onChanged}
        />
      ) : null}
      {routes.length === 0 ? (
        <EmptyState
          title={needle === "" ? t("endpoints.emptyTitle") : t("endpoints.noMatch")}
          lead={needle === "" ? t("endpoints.emptyLead") : undefined}
          testId="routes-empty"
        />
      ) : (
        <DataTable
          label={t("endpoints.title")}
          columns={table}
          rows={routes}
          rowKey={(row) => row.id}
          selected={filters.route === "" ? undefined : filters.route}
          testId="routes-table"
        />
      )}
      <Drawer
        open={selected !== null}
        title={selected ? `${selected.method} ${selected.path}` : ""}
        onClose={() => setFilters({ route: "" })}
        testId="route-drawer"
      >
        {selected ? (
          <RouteDetail
            key={selected.id}
            site={props.site}
            draft={props.draft}
            route={selected}
            editable={editable}
            onChanged={props.onChanged}
            onDeleted={() => {
              setFilters({ route: "" });
              props.onChanged();
            }}
          />
        ) : null}
      </Drawer>
      <Dialog
        open={adding}
        title={t("endpoints.add")}
        onClose={() => setAdding(false)}
        size="wide"
        testId="route-add-dialog"
      >
        <p className="text-sm text-muted">{t("endpoints.addLead")}</p>
        <AssistForm
          site={props.site}
          revision={props.draft.revision}
          mode="observe"
          onSaved={() => {
            setAdding(false);
            props.onChanged();
          }}
          onBack={() => setAdding(false)}
          onStale={props.onChanged}
        />
      </Dialog>
    </>
  );
}

function RollbackForm(props: { site: string; onDone: (done: boolean) => void }) {
  const { t } = useApp();
  const { guard, dialog } = useReauth();
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const valid = isReason(reason);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (!valid) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await guard(() => api.policy.rollback(props.site, reason.trim()));
      props.onDone(true);
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }
  return (
    <>
      {dialog}
      <form onSubmit={submit} noValidate className="flex flex-col gap-4">
        <p className="text-sm text-muted">{t("endpoints.rollbackLead")}</p>
        <ErrorNotice error={error} testId="rollback-error" />
        <TextAreaField
          label={t("common.reason")}
          hint={t("common.reasonHint", { min: REASON_MIN, max: REASON_MAX })}
          error={
            touched && !valid ? t("common.reasonError", { min: REASON_MIN, max: REASON_MAX }) : undefined
          }
          value={reason}
          maxLength={REASON_MAX}
          required
          autoFocus
          onChange={(event) => setReason(event.target.value)}
          testId="rollback-reason"
        />
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={() => props.onDone(false)}>{t("common.cancel")}</Button>
          <Button type="submit" variant="danger" busy={busy} data-testid="rollback-submit">
            {t("endpoints.rollback")}
          </Button>
        </div>
      </form>
    </>
  );
}

function Rollout(props: { status: RolloutStatus }) {
  const { t } = useApp();
  const { status } = props;
  const pointer = (value: RolloutStatus["active"]) => (value ? value.label : t("common.none"));
  const columns: Column<RolloutAgent>[] = [
    { id: "name", header: t("integrations.agent"), cell: (row) => row.name },
    {
      id: "link",
      header: t("integrations.link"),
      cell: (row) => (
        <StateBadge state={row.connected ? "allow" : "review"}>
          {row.connected ? t("integrations.connected") : t("integrations.notConnected")}
        </StateBadge>
      ),
    },
    {
      id: "running",
      header: t("endpoints.running"),
      mono: true,
      cell: (row) => row.policy_version || t("common.none"),
    },
    {
      id: "assigned",
      header: t("endpoints.assigned"),
      mono: true,
      cell: (row) => row.assigned_label || t("common.none"),
    },
    {
      id: "canary",
      header: t("endpoints.canary"),
      cell: (row) => (row.in_canary ? t("common.yes") : t("common.no")),
    },
    {
      id: "error",
      header: t("target.error"),
      mono: true,
      cell: (row) => row.policy_error || t("common.none"),
    },
  ];
  return (
    <>
      <Facts>
        <Fact label={t("endpoints.published")} testId="rollout-active">
          <code className="text-xs">{pointer(status.active)}</code>
        </Fact>
        <Fact label={t("endpoints.canary")}>
          <code className="text-xs">{pointer(status.canary)}</code>
        </Fact>
        <Fact label={t("endpoints.observed")}>
          <code className="text-xs">{pointer(status.shadow)}</code>
        </Fact>
      </Facts>
      {(status.agents ?? []).length > 0 ? (
        <DataTable
          label={t("endpoints.rolloutAgents")}
          columns={columns}
          rows={status.agents ?? []}
          rowKey={(row) => row.id}
          testId="rollout-agents"
        />
      ) : (
        <p className="text-sm text-muted">{t("integrations.agentsEmpty")}</p>
      )}
    </>
  );
}

function Versions(props: { site: string }) {
  const { t, time, label } = useApp();
  const { org } = useSession();
  const { guard, dialog } = useReauth();
  const toast = useToast();
  const versions = useResource(`versions:${props.site}`, (signal) => api.policy.versions(props.site, signal));
  const rollout = useResource(
    `rollout:${props.site}`,
    (signal) => api.policy.rolloutStatus(props.site, signal),
    {
      live: true,
    },
  );
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const [tested, setTested] = useState<{ label: string; summary: PolicyTestSummary } | null>(null);
  const [rollingBack, setRollingBack] = useState(false);
  const role = org;

  function refresh() {
    versions.reload();
    rollout.reload();
  }

  async function run(key: string, action: () => Promise<void>) {
    setBusy(key);
    setError(undefined);
    try {
      await action();
      refresh();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }

  function act(version: PolicyVersion, action: VersionAction) {
    return run(`${version.id}:${action}`, async () => {
      if (action === "test") {
        const result = await api.policy.test(props.site, version.id);
        setTested({ label: result.label, summary: result.test_summary });
      } else if (action === "observe") {
        await api.policy.observe(props.site, version.id);
      } else if (action === "approve") {
        await guard(() => api.policy.approve(props.site, version.id));
      } else if (action === "cancel") {
        await api.policy.cancel(props.site, version.id);
      } else {
        await api.policy.rollout(props.site, version.id, action);
      }
      toast(
        "ok",
        t("endpoints.actionDone", { action: t(`endpoints.action.${action}`), label: version.label }),
      );
    });
  }

  const columns: Column<PolicyVersion>[] = [
    { id: "label", header: t("events.version"), mono: true, cell: (row) => row.label },
    {
      id: "state",
      header: t("connector.state"),
      cell: (row) => (
        <StateBadge state={VERSION_STATES[row.state] ?? "neutral"} testId="version-state">
          {label("versionState", row.state)}
        </StateBadge>
      ),
    },
    { id: "routes", header: t("endpoints.routes"), align: "end", cell: (row) => row.routes },
    {
      id: "created",
      header: t("restriction.created"),
      cell: (row) => <span className="tabular">{time(row.created_at)}</span>,
    },
    { id: "note", header: t("endpoints.note"), cell: (row) => row.note || t("common.none") },
    {
      id: "actions",
      header: t("integrations.actions"),
      cell: (row) => {
        const actions = (VERSION_ACTIONS[row.state] ?? []).filter((action) =>
          can(role, ACTION_PERMISSION[action]),
        );
        return actions.length === 0 ? (
          t("common.none")
        ) : (
          <span className="flex flex-wrap gap-1.5">
            {actions.map((action) => (
              <Button
                key={action}
                busy={busy === `${row.id}:${action}`}
                disabled={busy !== "" && busy !== `${row.id}:${action}`}
                onClick={() => void act(row, action)}
                className="min-h-8 px-2.5 text-xs"
                data-testid={`version-${action}`}
              >
                {t(`endpoints.action.${action}`)}
              </Button>
            ))}
          </span>
        );
      },
    },
  ];

  return (
    <>
      {dialog}
      <ErrorNotice error={error} testId="versions-error" />
      <Card>
        <h2 className="mb-3 text-sm font-semibold text-fg">{t("endpoints.rollout")}</h2>
        <ResourceView state={rollout} rows={2}>
          {(data) => <Rollout status={data} />}
        </ResourceView>
      </Card>
      <PublishImpact site={props.site} />
      <Promote site={props.site} />
      {tested ? (
        <Notice
          tone={(tested.summary.failed ?? []).length === 0 ? "ok" : "bad"}
          title={t("endpoints.testResult", {
            label: tested.label,
            passed: tested.summary.passed,
            total: tested.summary.total,
          })}
          live="status"
          testId="test-result"
        >
          {(tested.summary.failed ?? []).length > 0 ? (
            <ul className="flex flex-col gap-1">
              {(tested.summary.failed ?? []).map((failure) => (
                <li key={failure.name}>
                  <code className="text-xs">{`${failure.name}: ${failure.expected} → ${failure.got_action} ${failure.got_reason}`}</code>
                </li>
              ))}
            </ul>
          ) : null}
        </Notice>
      ) : null}
      {can(role, "policy.write") ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            void run("build", async () => {
              const built = await api.policy.build(props.site, note.trim());
              setNote("");
              toast("ok", t("endpoints.built", { label: built.label }));
            });
          }}
          noValidate
          className="rounded-lg border border-line bg-surface p-3"
          data-testid="build-form"
        >
          <FieldRow className="sm:grid-cols-[minmax(0,28rem)_auto]">
            <TextField
              label={t("endpoints.note")}
              optional
              value={note}
              maxLength={200}
              onChange={(event) => setNote(event.target.value)}
              testId="build-note"
            />
            <FieldAction>
              <Button type="submit" variant="primary" busy={busy === "build"} data-testid="build-submit">
                {t("endpoints.build")}
              </Button>
              {can(role, "policy.publish") ? (
                <Button variant="danger" onClick={() => setRollingBack(true)} data-testid="rollback-open">
                  {t("endpoints.rollback")}
                </Button>
              ) : null}
            </FieldAction>
          </FieldRow>
        </form>
      ) : null}
      <ResourceView
        state={versions}
        rows={4}
        isEmpty={(data) => data.length === 0}
        empty={
          <EmptyState
            title={t("endpoints.versionsEmpty")}
            lead={t("endpoints.versionsEmptyLead")}
            testId="versions-empty"
          />
        }
      >
        {(data) => (
          <DataTable
            label={t("endpoints.versions")}
            columns={columns}
            rows={data}
            rowKey={(row) => row.id}
            testId="versions-table"
          />
        )}
      </ResourceView>
      <Dialog
        open={rollingBack}
        title={t("endpoints.rollbackTitle")}
        onClose={() => setRollingBack(false)}
        testId="rollback-dialog"
      >
        {rollingBack ? (
          <RollbackForm
            site={props.site}
            onDone={(done) => {
              setRollingBack(false);
              if (done) {
                toast("ok", t("endpoints.rolledBack"));
                refresh();
              }
            }}
          />
        ) : null}
      </Dialog>
    </>
  );
}

export function Endpoints() {
  const { t } = useApp();
  const { site } = useSession();
  const [filters, setFilters] = useUrlFilters(ENDPOINT_FILTERS);
  const siteId = site?.site.id ?? null;
  const view = VIEWS.find((item) => item === filters.view) ?? "routes";
  const draft = useResource(siteId === null ? null : `draft:${siteId}`, (signal) =>
    api.policy.draft(siteId ?? "", signal),
  );
  return (
    <Screen crumb="nav.endpoints" title={t("endpoints.title")} lead={t("endpoints.lead")}>
      <SitePicker />
      {siteId === null ? null : (
        <>
          <LearningState site={siteId} learning={draft.data?.learning === true} onChanged={draft.reload} />
          <Tabs
            label={t("endpoints.title")}
            base="endpoints"
            tabs={VIEWS.map((id) => ({ id, label: t(`endpoints.view.${id}`) }))}
            value={view}
            onChange={(next) => setFilters({ view: next === "routes" ? "" : next })}
          />
          <TabPanel base="endpoints" id={view}>
            {view === "routes" ? (
              <ResourceView state={draft} rows={6}>
                {(data) => <Routes key={siteId} site={siteId} draft={data} onChanged={draft.reload} />}
              </ResourceView>
            ) : view === "try" ? (
              <ResourceView state={draft} rows={6}>
                {(data) => <TryRequest key={siteId} site={siteId} draft={data} />}
              </ResourceView>
            ) : (
              <Versions key={siteId} site={siteId} />
            )}
          </TabPanel>
        </>
      )}
    </Screen>
  );
}
