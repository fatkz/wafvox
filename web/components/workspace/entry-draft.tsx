"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { useLoad } from "@/components/hooks";
import { EmptyState, ErrorState, LoadingState, StateBadge, TabPanel, Tabs } from "@/components/kit";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import { Badge, Button, CodeBlock, ErrorNotice, FieldAction, FieldRow, Notice } from "@/components/ui";
import { SelectField, TextAreaField, TextField, cx } from "@/components/ui";
import { isApiError } from "@/lib/api/client";
import { api } from "@/lib/api/browser";
import { ENTRY_STREAM_KINDS, ENTRY_STREAM_MATCHES } from "@/lib/api/entry";
import type { EntryDraftView, EntryKind } from "@/lib/api/entry";
import type { Key } from "@/lib/i18n/index";
import { can } from "@/lib/permissions";
import {
  ENTRY_LIMITS,
  addStreamRow,
  checkTone,
  diffRows,
  diffSize,
  editStreamRow,
  entryField,
  entryFields,
  entryForm,
  entryRequest,
  removeStreamRow,
  streamRowFaults,
} from "@/lib/views/entry-draft";
import type { DiffRowKind, EntryField, EntryForm, EntryPathField } from "@/lib/views/entry-draft";
import type { StreamFault } from "@/lib/views/entry-draft";
import { suggestedAgents } from "@/lib/views/first-run";

const PATH_LABELS: Record<EntryPathField, Key> = {
  certificate_file: "entryDraft.certificateFile",
  certificate_key_file: "entryDraft.certificateKeyFile",
  agent_ca_file: "entryDraft.agentCaFile",
  client_certificate_file: "entryDraft.clientCertificateFile",
  client_certificate_key_file: "entryDraft.clientCertificateKeyFile",
};

const STREAM_FAULTS: Record<StreamFault, Key> = {
  path: "entryDraft.streamPathError",
  prefix: "entryDraft.streamPrefixError",
  duplicate: "entryDraft.streamDuplicate",
};

const DIFF_ROWS: Record<DiffRowKind, string> = {
  header: "text-muted",
  hunk: "text-info-fg",
  add: "bg-ok-bg text-ok-fg",
  remove: "bg-bad-bg text-bad-fg",
  context: "text-fg",
};

function Settings(props: { view: EntryDraftView; suggest: boolean; onDone: (view: EntryDraftView) => void }) {
  const { t } = useApp();
  const toast = useToast();
  const kind = props.view.kind;
  const formKey = `${kind}:${props.view.current?.version ?? 0}`;
  const [edited, setEdited] = useState<{ key: string; form: EntryForm } | null>(null);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const stored = entryForm(props.view);
  const initial =
    props.suggest && props.view.current === null
      ? { ...stored, agents: suggestedAgents(props.view.agents, stored.agents) }
      : stored;
  const form = edited?.key === formKey ? edited.form : initial;
  const request = entryRequest(kind, form, props.view.agents);
  const problems = request.ok ? {} : request.problems;
  const refused = isApiError(error) ? entryField(error.field) : null;
  const update = (change: Partial<EntryForm>) => setEdited({ key: formKey, form: { ...form, ...change } });
  const fault = (field: EntryField, message = t("entryDraft.invalid")) =>
    (touched && problems[field]) || refused === field ? message : undefined;
  const streamFaults = streamRowFaults(form.stream_paths);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (!request.ok) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const next = await api.entryDrafts.generate(props.view.site_id, request.body);
      setTouched(false);
      setEdited(null);
      props.onDone(next);
      toast(
        "ok",
        next.changed
          ? t("entryDraft.generated", { n: next.current?.version ?? 0 })
          : t("entryDraft.unchanged", { n: next.current?.version ?? 0 }),
      );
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
      className="flex flex-col gap-4 rounded-lg border border-line bg-surface p-4"
      data-testid="entry-form"
    >
      <h3 className="text-sm font-semibold text-fg">{t("entryDraft.fields")}</h3>
      <ErrorNotice error={error} testId="entry-error" />
      <fieldset className="flex flex-col gap-3">
        <legend className="mb-1 text-sm font-medium text-fg">{t("entryDraft.agents")}</legend>
        <p className="text-xs text-muted">{t("entryDraft.agentsHint")}</p>
        {props.view.agents.map((agent, index) => (
          <TextField
            key={agent.id}
            label={t("entryDraft.agentAddress", { name: agent.name })}
            hint={agent.connected ? t("entryDraft.connected") : t("entryDraft.silent")}
            optional
            spellCheck={false}
            autoComplete="off"
            value={form.agents[agent.id] ?? ""}
            onChange={(event) => update({ agents: { ...form.agents, [agent.id]: event.target.value } })}
            className="font-mono"
            testId={`entry-agent-${index}`}
          />
        ))}
        {fault("agents") ? (
          <p className="text-xs font-medium text-bad-fg" role="alert" data-testid="entry-agents-error">
            {t("entryDraft.agentsError", { max: ENTRY_LIMITS.agents })}
          </p>
        ) : null}
      </fieldset>
      <FieldRow className="md:grid-cols-2">
        <TextField
          label={t("entryDraft.listenAddress")}
          hint={t("entryDraft.listenAddressHint")}
          optional
          spellCheck={false}
          value={form.listen_address}
          error={fault("listen_address")}
          onChange={(event) => update({ listen_address: event.target.value })}
          testId="entry-listen-address"
        />
        <TextField
          label={t("entryDraft.listenPort")}
          inputMode="numeric"
          value={form.listen_port}
          error={fault("listen_port")}
          onChange={(event) => update({ listen_port: event.target.value })}
          testId="entry-listen-port"
        />
        {kind === "nginx" ? (
          <TextField
            label={t("entryDraft.agentServerName")}
            hint={t("entryDraft.agentServerNameHint")}
            spellCheck={false}
            value={form.agent_server_name}
            error={fault("agent_server_name")}
            onChange={(event) => update({ agent_server_name: event.target.value })}
            testId="entry-agent-server-name"
          />
        ) : null}
        {entryFields(kind).map((field) => (
          <TextField
            key={field}
            label={t(PATH_LABELS[field])}
            hint={t("entryDraft.pathHint")}
            spellCheck={false}
            maxLength={ENTRY_LIMITS.path}
            value={form[field]}
            error={fault(field)}
            onChange={(event) => update({ [field]: event.target.value })}
            className="font-mono"
            testId={`entry-${field.replaceAll("_", "-")}`}
          />
        ))}
        <TextField
          label={t("entryDraft.bodyLimit")}
          hint={t("entryDraft.bodyLimitHint", { min: ENTRY_LIMITS.bodyMin, max: ENTRY_LIMITS.bodyMax })}
          inputMode="numeric"
          value={form.body_limit_bytes}
          error={fault("body_limit_bytes")}
          onChange={(event) => update({ body_limit_bytes: event.target.value })}
          testId="entry-body-limit"
        />
        <TextField
          label={t("entryDraft.connectTimeout")}
          hint={t("entryDraft.rangeHint", { max: ENTRY_LIMITS.connectMax })}
          inputMode="numeric"
          value={form.connect_timeout_seconds}
          error={fault("connect_timeout_seconds")}
          onChange={(event) => update({ connect_timeout_seconds: event.target.value })}
          testId="entry-connect-timeout"
        />
        <TextField
          label={t("entryDraft.readTimeout")}
          hint={t("entryDraft.rangeHint", { max: ENTRY_LIMITS.readMax })}
          inputMode="numeric"
          value={form.read_timeout_seconds}
          error={fault("read_timeout_seconds")}
          onChange={(event) => update({ read_timeout_seconds: event.target.value })}
          testId="entry-read-timeout"
        />
        <TextField
          label={t("entryDraft.streamTimeout")}
          hint={t("entryDraft.streamTimeoutHint", {
            min: ENTRY_LIMITS.streamMin,
            max: ENTRY_LIMITS.streamMax,
          })}
          inputMode="numeric"
          value={form.stream_timeout_seconds}
          error={fault("stream_timeout_seconds")}
          onChange={(event) => update({ stream_timeout_seconds: event.target.value })}
          testId="entry-stream-timeout"
        />
        <TextAreaField
          label={t("entryDraft.trustedProxies")}
          hint={t("entryDraft.trustedProxiesHint", { max: ENTRY_LIMITS.proxies })}
          optional
          spellCheck={false}
          value={form.trusted_proxies}
          error={fault("trusted_proxies")}
          onChange={(event) => update({ trusted_proxies: event.target.value })}
          className="font-mono"
          testId="entry-trusted-proxies"
        />
      </FieldRow>
      <fieldset className="flex flex-col gap-3" data-testid="entry-streams">
        <legend className="mb-1 text-sm font-medium text-fg">{t("entryDraft.streams")}</legend>
        <p className="text-xs text-muted">{t("entryDraft.streamsHint")}</p>
        {form.stream_paths.map((row, index) => {
          const problem = touched ? streamFaults[index] : null;
          return (
            <FieldRow
              key={index}
              className="md:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,1fr)_auto]"
              testId={`entry-stream-${index}`}
            >
              <TextField
                label={t("entryDraft.streamPath")}
                spellCheck={false}
                autoCapitalize="none"
                autoComplete="off"
                maxLength={ENTRY_LIMITS.streamPath}
                value={row.path}
                error={problem ? t(STREAM_FAULTS[problem]) : undefined}
                onChange={(event) =>
                  update({
                    stream_paths: editStreamRow(form.stream_paths, index, { path: event.target.value }),
                  })
                }
                className="font-mono"
                testId={`entry-stream-path-${index}`}
              />
              <SelectField
                label={t("entryDraft.streamKind")}
                value={row.kind}
                onChange={(event) => {
                  const kind = ENTRY_STREAM_KINDS.find((item) => item === event.target.value);
                  if (kind) update({ stream_paths: editStreamRow(form.stream_paths, index, { kind }) });
                }}
                testId={`entry-stream-kind-${index}`}
              >
                {ENTRY_STREAM_KINDS.map((item) => (
                  <option key={item} value={item}>
                    {t(`entryDraft.stream.${item}`)}
                  </option>
                ))}
              </SelectField>
              <SelectField
                label={t("entryDraft.streamMatch")}
                value={row.match}
                onChange={(event) => {
                  const match = ENTRY_STREAM_MATCHES.find((item) => item === event.target.value);
                  if (match) update({ stream_paths: editStreamRow(form.stream_paths, index, { match }) });
                }}
                testId={`entry-stream-match-${index}`}
              >
                {ENTRY_STREAM_MATCHES.map((item) => (
                  <option key={item} value={item}>
                    {t(`entryDraft.match.${item}`)}
                  </option>
                ))}
              </SelectField>
              <FieldAction>
                <Button
                  onClick={() => update({ stream_paths: removeStreamRow(form.stream_paths, index) })}
                  aria-label={t("entryDraft.streamRemove", { path: row.path.trim() || String(index + 1) })}
                  data-testid={`entry-stream-remove-${index}`}
                >
                  {t("common.remove")}
                </Button>
              </FieldAction>
            </FieldRow>
          );
        })}
        {refused === "stream_paths" ? (
          <p className="text-xs font-medium text-bad-fg" role="alert" data-testid="entry-streams-error">
            {t("entryDraft.invalid")}
          </p>
        ) : null}
        <div>
          <Button
            disabled={form.stream_paths.length >= ENTRY_LIMITS.streams}
            onClick={() => update({ stream_paths: addStreamRow(form.stream_paths) })}
            data-testid="entry-stream-add"
          >
            {t("entryDraft.streamAdd")}
          </Button>
        </div>
      </fieldset>
      <div>
        <Button type="submit" variant="primary" busy={busy} data-testid="entry-generate">
          {t("entryDraft.generate")}
        </Button>
      </div>
    </form>
  );
}

function Result(props: { view: EntryDraftView }) {
  const { t, label, time } = useApp();
  const toast = useToast();
  const current = props.view.current;
  if (current === null) {
    return (
      <EmptyState title={t("entryDraft.emptyTitle")} lead={t("entryDraft.emptyLead")} testId="entry-empty" />
    );
  }
  const rows = diffRows(props.view.diff);
  const size = diffSize(rows);
  async function copy(content: string) {
    try {
      await navigator.clipboard.writeText(content);
      toast("ok", t("entryDraft.copied"));
    } catch {
      toast("bad", t("entryDraft.copyFailed"));
    }
  }
  return (
    <div className="flex flex-col gap-5" data-testid="entry-result">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-fg">{t("entryDraft.draft")}</h3>
            <Badge tone="info" testId="entry-version">
              {t("entryDraft.version", { n: current.version })}
            </Badge>
            <span className="text-xs text-muted tabular">{time(current.created_at)}</span>
          </div>
          <Button onClick={() => void copy(current.content)} data-testid="entry-copy">
            {t("entryDraft.copy")}
          </Button>
        </div>
        <p className="text-xs text-muted" data-testid="entry-file">
          {t("entryDraft.fileName", { file: current.file_name })}
        </p>
        <div data-testid="entry-content">
          <CodeBlock label={t("entryDraft.draft")}>{current.content}</CodeBlock>
        </div>
      </div>
      <div className="flex flex-col gap-2" data-testid="entry-diff">
        <h3 className="text-sm font-semibold text-fg">{t("entryDraft.diff")}</h3>
        {props.view.previous === null ? (
          <p className="text-sm text-muted" data-testid="entry-diff-none">
            {t("entryDraft.noPrevious")}
          </p>
        ) : (
          <>
            <p className="text-xs text-muted" data-testid="entry-diff-size">
              {t("entryDraft.diffSize", { added: size.added, removed: size.removed })}
            </p>
            <pre
              tabIndex={0}
              aria-label={t("entryDraft.diff")}
              className="max-h-64 overflow-auto rounded-md border border-line bg-raised p-3 font-mono text-xs whitespace-pre"
              data-testid="entry-diff-text"
            >
              {rows.map((row, index) => (
                <span key={index} className={cx("block", DIFF_ROWS[row.kind])} data-kind={row.kind}>
                  {row.text}
                </span>
              ))}
            </pre>
          </>
        )}
      </div>
      <div className="flex flex-col gap-2" data-testid="entry-checks">
        <h3 className="text-sm font-semibold text-fg">{t("entryDraft.checks")}</h3>
        <Notice tone="info" testId="entry-never">
          {t("entryDraft.never")}
        </Notice>
        <Notice tone={props.view.ready ? "ok" : "warn"} testId="entry-ready">
          {props.view.ready ? t("entryDraft.ready") : t("entryDraft.notReady")}
        </Notice>
        <ul className="flex flex-col gap-2">
          {props.view.checks.map((check) => (
            <li
              key={check.id}
              className="flex flex-wrap items-center gap-2 text-sm text-fg"
              data-testid={`entry-check-${check.id}`}
              data-state={check.state}
            >
              <StateBadge state={checkTone(check.state)}>{label("entryDraft.state", check.state)}</StateBadge>
              <span>
                {t(`entryDraft.check.${check.id}` as Key, { count: check.count, total: check.total })}
              </span>
              {check.id === "stream_routes" && check.items?.length ? (
                <span className="text-muted">{t("entryDraft.checkMissing")}</span>
              ) : null}
              {check.items?.map((item) => (
                <code key={item} className="rounded bg-raised px-1.5 py-0.5 font-mono text-xs">
                  {item}
                </code>
              ))}
              {check.command ? (
                <code className="rounded bg-raised px-1.5 py-0.5 font-mono text-xs">{check.command}</code>
              ) : null}
            </li>
          ))}
        </ul>
      </div>
      <div className="flex flex-col gap-2" data-testid="entry-rollback">
        <h3 className="text-sm font-semibold text-fg">{t("entryDraft.rollback")}</h3>
        <ol className="flex list-decimal flex-col gap-2 pl-5 text-sm text-fg">
          {props.view.rollback.map((step) => (
            <li key={step.id} data-testid={`entry-step-${step.id}`}>
              {step.id === "restore"
                ? step.version === null
                  ? t("entryDraft.step.restoreFirst")
                  : t("entryDraft.step.restore", { n: step.version })
                : t(`entryDraft.step.${step.id}`)}
              {step.command ? (
                <code className="ml-2 rounded bg-raised px-1.5 py-0.5 font-mono text-xs">{step.command}</code>
              ) : null}
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}

export function EntryDraft(props: { org: string; siteId: string; suggest?: boolean }) {
  const { t } = useApp();
  const { org } = useSession();
  const [kind, setKind] = useState<EntryKind | null>(null);
  const state = useLoad(`entry-draft:${props.org}:${props.siteId}:${kind ?? ""}`, (signal) =>
    api.entryDrafts.show(props.siteId, kind ?? undefined, signal),
  );
  const writable = org?.organization_id === props.org && can(org, "project.write");
  const view = state.data;
  const shown = kind ?? view?.kind ?? "nginx";
  const kinds = (view?.kinds ?? ["nginx", "apache"]).map((id) => ({ id, label: t(`entryDraft.kind.${id}`) }));
  return (
    <section className="flex flex-col gap-4" data-testid="entry-draft" aria-labelledby="entry-draft-title">
      <h2 id="entry-draft-title" className="text-sm font-semibold text-fg">
        {t("entryDraft.title")}
      </h2>
      <p className="max-w-3xl text-sm text-muted">{t("entryDraft.lead")}</p>
      <Tabs label={t("entryDraft.kinds")} base="entry-draft" tabs={kinds} value={shown} onChange={setKind} />
      <TabPanel base="entry-draft" id={shown}>
        {view === undefined || view.kind !== shown ? (
          state.error ? (
            <ErrorState error={state.error} onRetry={state.reload} />
          ) : (
            <LoadingState rows={3} />
          )
        ) : (
          <>
            {view.agents.length === 0 ? (
              <Notice tone="warn" testId="entry-no-agents">
                {t("entryDraft.noAgents")}
              </Notice>
            ) : writable ? (
              <Settings view={view} suggest={props.suggest === true} onDone={state.replace} />
            ) : (
              <p className="text-sm text-muted" data-testid="entry-read-only">
                {t("entryDraft.readOnly")}
              </p>
            )}
            <Result view={view} />
          </>
        )}
      </TabPanel>
    </section>
  );
}
