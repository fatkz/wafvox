"use client";

import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { useLoad } from "@/components/hooks";
import { Checkbox, ErrorState, LoadingState, StateBadge } from "@/components/kit";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  ErrorNotice,
  Fact,
  Facts,
  FieldRow,
  Notice,
  SelectField,
  TextAreaField,
  TextField,
} from "@/components/ui";
import { api } from "@/lib/api/browser";
import { UNSEEN_REASONS } from "@/lib/api/connection";
import type { ConnectionTest, ConnectionView, RequestEvidence, UnseenReason } from "@/lib/api/connection";
import type { PolicyParam, UnseenList, UnseenSuggestion } from "@/lib/api/types";
import { can } from "@/lib/permissions";

const POLL_MS = 1500;
const POLL_LIMIT = 80;

function pause(ms: number): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  setTimeout(resolve, ms);
  return promise;
}

function Evidence(props: { item: RequestEvidence }) {
  const { t } = useApp();
  const { item } = props;
  const origin = item.origin;
  return (
    <li
      className="flex flex-col gap-3 rounded-md border border-line p-3"
      data-testid={`connection-request-${item.kind}`}
      data-passed={item.passed ? "true" : "false"}
    >
      <div className="flex flex-wrap items-center gap-2">
        <StateBadge state={item.passed ? "allow" : "block"}>
          {item.passed ? t("connection.requestPassed") : t("connection.requestFailed")}
        </StateBadge>
        <span className="text-sm font-medium text-fg">{t(`connection.kind.${item.kind}`)}</span>
      </div>
      <Facts>
        <Fact label={t("connection.arrived")} testId={`connection-arrived-${item.kind}`}>
          {item.arrived
            ? t("connection.arrivedAt", { agent: item.agent_name || item.agent_id, entry: item.entry })
            : t("connection.notArrived")}
        </Fact>
        <Fact label={t("connection.applied")} testId={`connection-applied-${item.kind}`}>
          {item.applied || t("common.none")}
          {item.reason_code ? <code className="ml-1 text-xs">{item.reason_code}</code> : null}
        </Fact>
        <Fact label={t("connection.statuses")} testId={`connection-status-${item.kind}`}>
          {t("connection.statusPair", { agent: item.agent_status || "-", client: item.client_status || "-" })}
        </Fact>
        <Fact label={t(`connection.origin.${origin.kind}`)} testId={`connection-origin-${item.kind}`}>
          {origin.kind === "counter"
            ? origin.delta === null
              ? t("connection.counterUnread")
              : t("connection.counterDelta", { delta: origin.delta, expected: origin.expected_delta })
            : origin.forwarded === null
              ? t("connection.forwardUnknown")
              : origin.forwarded
                ? t("connection.forwarded")
                : t("connection.notForwarded")}
        </Fact>
        <Fact label={t("connection.body")}>
          {item.arrived
            ? item.body_intact
              ? t("connection.bodyIntact")
              : t("connection.bodyAltered")
            : t("common.none")}
        </Fact>
      </Facts>
      {origin.kind === "forward_record" ? (
        <p className="text-xs text-muted">{t("connection.weaker")}</p>
      ) : null}
      {item.problems.length > 0 ? (
        <ul className="flex flex-wrap gap-2" aria-label={t("connection.problems")}>
          {item.problems.map((code) => (
            <li key={code}>
              <code className="text-xs text-bad-fg">{code}</code>
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function TestResult(props: { test: ConnectionTest }) {
  const { t, time } = useApp();
  const { test } = props;
  const tone = test.state === "passed" ? "allow" : test.state === "failed" ? "block" : "info";
  return (
    <div className="flex flex-col gap-3" data-testid="connection-result">
      <div className="flex flex-wrap items-center gap-2">
        <StateBadge state={tone} testId="connection-state">
          {t(`connection.state.${test.state}`)}
        </StateBadge>
        {test.failure_code ? <code className="text-xs text-bad-fg">{test.failure_code}</code> : null}
        <span className="text-xs text-muted">{time(test.finished_at ?? test.created_at)}</span>
      </div>
      <p className="text-sm text-muted">
        {t("connection.sentTo", { entry: test.result?.entry || test.entry, path: test.path })}
        {test.result?.dialed === "override" ? ` ${t("connection.dialedOverride")}` : ""}
      </p>
      {test.result ? (
        <ul className="flex flex-col gap-3">
          {test.result.requests.map((item) => (
            <Evidence key={item.kind} item={item} />
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function Settings(props: { site: string; view: ConnectionView; onSaved: (view: ConnectionView) => void }) {
  const { t } = useApp();
  const { org } = useSession();
  const toast = useToast();
  const { settings } = props.view;
  const [form, setForm] = useState({
    path: settings.probe_path,
    media: settings.probe_content_type,
    body: settings.probe_body,
    counter: settings.counter_url,
    declared: settings.declared,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const writable = can(org, "project.write");
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const saved = await api.connection.configure(props.site, {
        probe_path: form.path.trim(),
        probe_content_type: form.media.trim(),
        probe_body: form.body,
        counter_url: form.counter.trim(),
        declared: form.declared,
      });
      toast("ok", t("connection.saved"));
      props.onSaved(saved);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  const toggle = (reason: UnseenReason, on: boolean) =>
    setForm((current) => ({
      ...current,
      declared: on ? [...current.declared, reason] : current.declared.filter((item) => item !== reason),
    }));
  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4" data-testid="connection-form">
      <ErrorNotice error={error} testId="connection-settings-error" />
      <FieldRow gap="wide" className="md:grid-cols-2">
        <TextField
          label={t("connection.path")}
          hint={t("connection.pathHint")}
          value={form.path}
          maxLength={512}
          disabled={!writable}
          autoCapitalize="none"
          spellCheck={false}
          onChange={(event) => setForm((current) => ({ ...current, path: event.target.value }))}
          testId="connection-path"
        />
        <TextField
          label={t("connection.media")}
          value={form.media}
          maxLength={100}
          disabled={!writable}
          autoCapitalize="none"
          spellCheck={false}
          onChange={(event) => setForm((current) => ({ ...current, media: event.target.value }))}
          testId="connection-media"
        />
        <TextAreaField
          label={t("connection.bodyField")}
          hint={t("connection.bodyHint")}
          value={form.body}
          maxLength={4096}
          disabled={!writable}
          spellCheck={false}
          onChange={(event) => setForm((current) => ({ ...current, body: event.target.value }))}
          testId="connection-body"
        />
        <TextField
          label={t("connection.counter")}
          hint={t("connection.counterHint")}
          value={form.counter}
          maxLength={2048}
          disabled={!writable}
          inputMode="url"
          autoCapitalize="none"
          spellCheck={false}
          onChange={(event) => setForm((current) => ({ ...current, counter: event.target.value }))}
          testId="connection-counter"
        />
      </FieldRow>
      <fieldset className="flex flex-col gap-1">
        <legend className="text-sm font-medium text-fg">{t("connection.declared")}</legend>
        <p className="text-xs text-muted">{t("connection.declaredHint")}</p>
        {UNSEEN_REASONS.map((reason) => (
          <Checkbox
            key={reason}
            checked={form.declared.includes(reason)}
            disabled={!writable}
            onChange={(on) => toggle(reason, on)}
            label={t(`coverage.reason.${reason}`)}
            testId={`connection-declared-${reason}`}
          />
        ))}
      </fieldset>
      {writable ? (
        <div>
          <Button type="submit" busy={busy} data-testid="connection-save">
            {t("connection.save")}
          </Button>
        </div>
      ) : null}
    </form>
  );
}

export function ConnectionCheck(props: { site: string; onFinished: () => void; onSaved?: () => void }) {
  const { t } = useApp();
  const { org } = useSession();
  const state = useLoad(`connection:${props.site}`, (signal) => api.connection.show(props.site, signal));
  const [running, setRunning] = useState<ConnectionTest | null>(null);
  const [error, setError] = useState<unknown>(undefined);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  if (state.error !== undefined && state.data === undefined) {
    return <ErrorState error={state.error} onRetry={state.reload} />;
  }
  if (state.data === undefined) {
    return <LoadingState rows={2} />;
  }
  const view = state.data;
  const configured = view.settings.probe_path !== "" && view.settings.probe_body !== "";
  const shown = running ?? view.latest_test;
  async function run() {
    setError(undefined);
    try {
      let current = await api.connection.start(props.site);
      setRunning(current);
      for (let round = 0; round < POLL_LIMIT && current.state === "running" && alive.current; round += 1) {
        await pause(POLL_MS);
        current = await api.connection.test(props.site, current.id);
        if (alive.current) {
          setRunning(current);
        }
      }
      if (alive.current) {
        state.reload();
        props.onFinished();
      }
    } catch (failure) {
      if (alive.current) {
        setError(failure);
        setRunning(null);
      }
    }
  }
  const readiness = view.readiness;
  return (
    <div className="flex flex-col gap-4" data-testid="connection-check">
      <p className="text-sm text-muted">{t("connection.lead", { entry: view.entry })}</p>
      <Facts>
        <Fact label={t("connection.readyConnection")} testId="connection-proven">
          <StateBadge state={readiness.connection ? "allow" : "review"}>
            {readiness.connection ? t("connection.proven") : t("connection.notProven")}
          </StateBadge>
        </Fact>
        <Fact label={t("connection.readyConnectors")} testId="connection-connectors">
          <StateBadge state={readiness.connectors ? "allow" : "review"}>
            {readiness.connector_count === 0
              ? t("connection.noConnectors")
              : readiness.connectors
                ? t("connection.connectorsGreen")
                : t("connection.connectorsPending")}
          </StateBadge>
        </Fact>
        <Fact label={t("connection.readyEnforcement")} testId="connection-ready">
          <StateBadge state={readiness.ready ? "allow" : "block"}>
            {readiness.ready ? t("connection.ready") : t("connection.notReady")}
          </StateBadge>
        </Fact>
      </Facts>
      <Notice tone="info" title={t("connection.heartbeatTitle")}>
        {t("connection.heartbeatLead")}
      </Notice>
      <Settings
        key={view.settings.updated_at ?? "new"}
        site={props.site}
        view={view}
        onSaved={state.replace}
      />
      <ErrorNotice error={error} testId="connection-error" />
      {can(org, "site.verify") ? (
        <div>
          <Button
            variant="primary"
            busy={running?.state === "running"}
            disabled={!configured}
            onClick={() => void run()}
            data-testid="connection-run"
          >
            {t("connection.run")}
          </Button>
        </div>
      ) : (
        <Notice tone="warn" testId="connection-forbidden">
          {t("connection.forbidden")}
        </Notice>
      )}
      {shown ? <TestResult test={shown} /> : null}
    </div>
  );
}

const ROUTE_ID = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const UUID_PATTERN = "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$";

function Constraint(props: { param: PolicyParam }) {
  const { t } = useApp();
  const { param } = props;
  const parts: string[] = [];
  if (param.enum && param.enum.length > 0) {
    parts.push(t("coverage.constraint.enum", { values: param.enum.join(", ") }));
  }
  if (param.pattern === UUID_PATTERN) {
    parts.push(t("coverage.constraint.uuid"));
  } else if (param.max_length !== undefined) {
    parts.push(t("coverage.constraint.maxLength", { count: param.max_length }));
  }
  if (param.minimum !== undefined) {
    parts.push(t("coverage.constraint.minimum", { value: param.minimum }));
  }
  return <span className="text-xs text-muted">{parts.join(", ")}</span>;
}

function Suggestion(props: {
  site: string;
  item: UnseenSuggestion;
  onClose: () => void;
  onAdded: () => void;
}) {
  const { t, label } = useApp();
  const { org } = useSession();
  const toast = useToast();
  const [id, setId] = useState(props.item.route.id);
  const [mode, setMode] = useState("observe");
  const [confirmed, setConfirmed] = useState(!props.item.wide);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const route = props.item.route;
  const rows = [
    ...(route.path_params ?? []).map((param) => ({ location: "path", param })),
    ...(route.query ?? []).map((param) => ({ location: "query", param })),
  ];
  const valid = ROUTE_ID.test(id);
  async function add(event: FormEvent) {
    event.preventDefault();
    if (!valid || !confirmed) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const draft = await api.policy.draft(props.site);
      await api.policy.putRoute(props.site, draft.revision, { ...route, id, mode });
      toast("ok", t("coverage.suggestAdded", { id }));
      props.onAdded();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form
      noValidate
      onSubmit={(event) => void add(event)}
      className="flex flex-col gap-3 rounded-lg border border-line bg-surface p-3"
      data-testid="unseen-suggestion"
    >
      <div>
        <h5 className="text-sm font-semibold text-fg">{t("coverage.suggestTitle")}</h5>
        <p className="text-xs text-muted">{t("coverage.suggestLead")}</p>
      </div>
      <Facts>
        <Fact label={t("coverage.suggestPath")} testId="unseen-suggestion-path">
          <code className="font-mono text-xs">{`${route.method} ${route.path}`}</code>
        </Fact>
      </Facts>
      <div className="flex flex-col gap-1">
        <h6 className="text-xs font-medium text-muted">{t("coverage.suggestParams")}</h6>
        {rows.length === 0 ? (
          <p className="text-sm text-fg">{t("coverage.suggestNoParams")}</p>
        ) : (
          <ul className="flex flex-col gap-1" data-testid="unseen-suggestion-params">
            {rows.map((row) => (
              <li
                key={`${row.location}.${row.param.name}`}
                className="flex flex-wrap items-baseline gap-2 text-sm text-fg"
                data-param={`${row.location}.${row.param.name}`}
                data-type={row.param.type}
              >
                <span className="text-xs text-muted">{label("coverage.location", row.location)}</span>
                <code className="font-mono text-xs">{row.param.name}</code>
                <span>{row.param.type}</span>
                <Constraint param={row.param} />
              </li>
            ))}
          </ul>
        )}
      </div>
      {props.item.templates > 1 ? (
        <p className="text-xs text-muted" data-testid="unseen-suggestion-merged">
          {t("coverage.suggestMerged", { count: props.item.templates })}
        </p>
      ) : null}
      {props.item.wide ? (
        <Notice tone="warn" testId="unseen-suggestion-wide">
          {t("coverage.suggestWide")}
        </Notice>
      ) : null}
      {props.item.notes.map((note) => (
        <Notice key={note} tone="warn" testId={`unseen-note-${note}`}>
          {label("coverage.note", note)}
        </Notice>
      ))}
      {can(org, "policy.write") ? (
        <>
          <FieldRow className="sm:grid-cols-2">
            <TextField
              label={t("coverage.suggestId")}
              value={id}
              maxLength={63}
              onChange={(event) => setId(event.target.value)}
              error={valid ? undefined : t("coverage.suggestIdInvalid")}
              testId="unseen-suggestion-id"
            />
            <SelectField
              label={t("coverage.suggestMode")}
              value={mode}
              onChange={(event) => setMode(event.target.value)}
              testId="unseen-suggestion-mode"
            >
              <option value="observe">{t("coverage.mode.observe")}</option>
              <option value="enforce">{t("coverage.mode.enforce")}</option>
            </SelectField>
          </FieldRow>
          {props.item.wide ? (
            <Checkbox
              checked={confirmed}
              onChange={setConfirmed}
              label={t("coverage.suggestConfirm")}
              testId="unseen-suggestion-confirm"
            />
          ) : null}
          <ErrorNotice error={error} testId="unseen-suggestion-error" />
        </>
      ) : null}
      <div className="flex flex-wrap gap-2">
        {can(org, "policy.write") ? (
          <Button
            type="submit"
            variant="primary"
            busy={busy}
            disabled={!valid || !confirmed}
            data-testid="unseen-suggestion-add"
          >
            {t("coverage.suggestAdd")}
          </Button>
        ) : null}
        <Button onClick={props.onClose} data-testid="unseen-suggestion-close">
          {t("coverage.suggestClose")}
        </Button>
      </div>
    </form>
  );
}

function UnseenRoutes(props: { site: string }) {
  const { t, number } = useApp();
  const [list, setList] = useState<UnseenList | null>(null);
  const [open, setOpen] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  async function load() {
    setBusy(true);
    setError(undefined);
    try {
      setList(await api.policy.unseen(props.site));
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  const lost = list === null ? 0 : list.dropped + list.overflow + list.skipped;
  return (
    <div className="flex flex-col gap-2" data-testid="unseen-routes">
      <h4 className="text-xs font-medium text-muted">{t("coverage.unmatched")}</h4>
      <p className="text-xs text-muted">{t("coverage.unmatchedLead", { days: list?.window_days ?? 7 })}</p>
      <ErrorNotice error={error} testId="unseen-error" />
      {list === null ? (
        <div>
          <Button busy={busy} onClick={() => void load()} data-testid="unseen-load">
            {t("coverage.unmatchedShow")}
          </Button>
        </div>
      ) : list.items.length === 0 ? (
        <p className="text-sm text-fg" data-testid="unseen-empty">
          {t("coverage.unmatchedEmpty")}
        </p>
      ) : (
        <ul className="flex flex-col gap-2" data-testid="unseen-list">
          {list.items.map((item) => {
            const key = `${item.method} ${item.path}`;
            return (
              <li key={key} className="flex flex-col gap-2" data-testid="unseen-item" data-path={item.path}>
                <div className="flex flex-wrap items-center gap-2 text-sm text-fg">
                  <code className="font-mono text-xs">{key}</code>
                  <span className="tabular text-muted">
                    {t("coverage.unmatchedHits", { count: number(item.hits) })}
                  </span>
                  {item.covered ? (
                    <StateBadge state="allow" testId="unseen-covered">
                      {t("coverage.unmatchedCovered")}
                    </StateBadge>
                  ) : (
                    <Button
                      className="min-h-8 px-2.5 text-xs"
                      onClick={() => setOpen(open === key ? "" : key)}
                      data-testid="unseen-suggest"
                    >
                      {t("coverage.suggest")}
                    </Button>
                  )}
                </div>
                {open === key && !item.covered ? (
                  <Suggestion
                    site={props.site}
                    item={item}
                    onClose={() => setOpen("")}
                    onAdded={() => {
                      setOpen("");
                      void load();
                    }}
                  />
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      {lost > 0 && list !== null ? (
        <p className="text-xs text-muted" data-testid="unseen-lost">
          {t("coverage.unmatchedLost", {
            dropped: number(list.dropped),
            overflow: number(list.overflow),
            skipped: number(list.skipped),
          })}
        </p>
      ) : null}
    </div>
  );
}

export function Coverage(props: { site: string; version?: number }) {
  const { t, number, time, label } = useApp();
  const state = useLoad(
    `coverage:${props.site}`,
    (signal) => api.connection.coverage(props.site, signal),
    props.version,
  );
  if (state.error !== undefined && state.data === undefined) {
    return <ErrorState error={state.error} onRetry={state.reload} />;
  }
  if (state.data === undefined) {
    return <LoadingState rows={2} />;
  }
  const data = state.data;
  return (
    <section className="flex flex-col gap-4" data-testid="coverage" aria-labelledby="coverage-title">
      <div>
        <h3 id="coverage-title" className="text-sm font-semibold text-fg">
          {t("coverage.title")}
        </h3>
        <p className="text-xs text-muted">{t("coverage.lead", { hours: data.window_hours })}</p>
      </div>
      <div className="flex flex-col gap-2" data-testid="coverage-sources">
        <h4 className="text-xs font-medium text-muted">{t("coverage.sources")}</h4>
        {data.sources.length === 0 ? (
          <p className="text-sm text-fg">{t("coverage.noSources")}</p>
        ) : (
          <ul className="flex flex-col gap-1">
            {data.sources.map((item) => (
              <li key={`${item.entry}-${item.agent_id}`} className="flex flex-wrap gap-2 text-sm text-fg">
                <span className="font-medium">{label("coverage.entry", item.entry)}</span>
                <span className="text-muted">{item.agent_name || item.agent_id}</span>
                <span className="tabular">{number(item.requests)}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="flex flex-col gap-2" data-testid="coverage-routes">
        <h4 className="text-xs font-medium text-muted">{t("coverage.routes")}</h4>
        <Facts>
          <Fact label={t("coverage.defined")} testId="coverage-defined">
            {number(data.routes.defined)}
          </Fact>
          <Fact label={t("coverage.withTraffic")} testId="coverage-with-traffic">
            {number(data.routes.with_traffic)}
          </Fact>
          <Fact label={t("coverage.withoutTraffic")} testId="coverage-without-traffic">
            {number(data.routes.without_traffic)}
          </Fact>
          <Fact label={t("coverage.streamed")} testId="coverage-streamed">
            {number(data.routes.streamed_uninspected)}
          </Fact>
        </Facts>
      </div>
      <div className="flex flex-col gap-2">
        <h4 className="text-xs font-medium text-muted">{t("coverage.unseen")}</h4>
        <ul className="flex flex-col gap-2">
          {data.unseen.map((item) => (
            <li
              key={item.reason}
              className="flex flex-wrap items-center gap-2 text-sm text-fg"
              data-testid={`coverage-unseen-${item.reason}`}
              data-source={item.source}
            >
              <span className="font-medium">{t(`coverage.reason.${item.reason}`)}</span>
              <StateBadge state={item.source === "none" ? "neutral" : "review"}>
                {t(`coverage.source.${item.source}`)}
              </StateBadge>
              {item.evidence.length > 0 ? (
                <code className="text-xs text-muted">{item.evidence.join(", ")}</code>
              ) : null}
            </li>
          ))}
        </ul>
        {data.measured_at ? (
          <p className="text-xs text-muted">{t("coverage.measuredAt", { at: time(data.measured_at) })}</p>
        ) : null}
      </div>
      <UnseenRoutes site={props.site} />
    </section>
  );
}
