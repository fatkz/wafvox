"use client";

import { useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { DataTable, ErrorState, Icon, LoadingState, EmptyState } from "@/components/kit";
import type { Column } from "@/components/kit";
import { DocFrame, Para, Section } from "@/components/site/docs";
import { Badge, Button, CodeBlock, FieldRow, TextField } from "@/components/ui";
import type { Tone } from "@/components/ui";
import { ApiError } from "@/lib/api/client";
import {
  DOCUMENT_JSON,
  DOCUMENT_YAML,
  PathError,
  canTry,
  curl,
  groups,
  isDocument,
  matches,
  operations,
  tryInit,
} from "@/lib/apidoc";
import type { ApiDocument, Operation, Parameter, SchemaNode, TryRequest, Values } from "@/lib/apidoc";

const TONES: Record<string, Tone> = { get: "info", post: "ok", put: "warn", patch: "warn", delete: "bad" };
const SHOWN_BYTES = 64 * 1024;

type Load =
  | { state: "loading" }
  | { state: "failed"; error: unknown }
  | { state: "ready"; doc: ApiDocument; origin: string };

function MethodBadge(props: { method: string }) {
  return (
    <Badge tone={TONES[props.method] ?? "neutral"} data={{ method: props.method }}>
      <span className="w-12 text-center font-mono">{props.method.toUpperCase()}</span>
    </Badge>
  );
}

function SchemaTree(props: { node: SchemaNode; testId?: string }) {
  const { t } = useApp();
  const render = (node: SchemaNode, key: string) => (
    <li key={key} className="flex flex-col gap-1">
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] leading-5">
        {node.name !== "" ? <code className="font-mono font-medium text-fg">{node.name}</code> : null}
        {node.ref !== "" && node.ref !== node.type ? (
          <code className="font-mono text-xs font-medium text-accent">{node.ref}</code>
        ) : null}
        <span className="font-mono text-xs text-muted">{node.type}</span>
        {node.required ? <Badge tone="neutral">{t("docs.api.required")}</Badge> : null}
        {node.values.length > 0 ? (
          <span className="font-mono text-xs break-all text-muted">{node.values.join(" | ")}</span>
        ) : null}
      </p>
      {node.children.length > 0 ? (
        <ul className="ml-2 flex flex-col gap-1.5 border-l border-line pl-3">
          {node.children.map((child, index) => render(child, `${key}.${child.name || index}`))}
        </ul>
      ) : null}
    </li>
  );
  return (
    <ul className="flex flex-col gap-1.5" data-testid={props.testId}>
      {render(props.node, "root")}
    </ul>
  );
}

function TryIt(props: { op: Operation; values: Values; onChange: (key: string, value: string) => void }) {
  const { t } = useApp();
  const [busy, setBusy] = useState(false);
  const [invalid, setInvalid] = useState("");
  const [answer, setAnswer] = useState<{ status: number; body: string } | null>(null);
  const [failed, setFailed] = useState(false);
  const fields = props.op.parameters.filter((param) => param.in !== "cookie");

  const send = async (event: FormEvent) => {
    event.preventDefault();
    setInvalid("");
    setFailed(false);
    let request: TryRequest;
    try {
      request = tryInit(props.op, props.values);
    } catch (error) {
      if (error instanceof PathError) {
        setInvalid(error.parameter);
        return;
      }
      throw error;
    }
    setBusy(true);
    try {
      const response = await fetch(request.url, request.init);
      const raw = await response.text();
      let body = raw;
      try {
        body = JSON.stringify(JSON.parse(raw), null, 2);
      } catch {
        body = raw;
      }
      setAnswer({
        status: response.status,
        body: body.length > SHOWN_BYTES ? body.slice(0, SHOWN_BYTES) : body,
      });
    } catch {
      setAnswer(null);
      setFailed(true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="flex flex-col gap-3" onSubmit={send} data-testid={`api-try-${props.op.id}`}>
      <Para>{t("docs.api.tryLead")}</Para>
      {fields.length > 0 ? (
        <FieldRow className="sm:grid-cols-2">
          {fields.map((param) => {
            const key = `${param.in}:${param.name}`;
            return (
              <TextField
                key={key}
                label={param.name}
                hint={t(`docs.api.in.${param.in}`)}
                optional={!param.required}
                value={props.values[key] ?? ""}
                onChange={(event) => props.onChange(key, event.target.value)}
                error={invalid === param.name ? t("docs.api.tryInvalid", { name: param.name }) : undefined}
                autoComplete="off"
                spellCheck={false}
                testId={`api-try-field-${param.in}-${param.name}`}
              />
            );
          })}
        </FieldRow>
      ) : null}
      <div>
        <Button type="submit" variant="primary" busy={busy} data-testid="api-try-send">
          <Icon name="play" />
          {t("docs.api.trySend")}
        </Button>
      </div>
      {failed ? (
        <p role="alert" className="text-sm font-medium text-bad-fg" data-testid="api-try-failed">
          {t("docs.api.tryFailed")}
        </p>
      ) : null}
      {answer ? (
        <div className="flex flex-col gap-2" aria-live="polite">
          <p className="text-sm font-medium text-fg" data-testid="api-try-status">
            {t("docs.api.tryStatus", { status: answer.status })}
          </p>
          <CodeBlock label={t("docs.api.tryResponse")}>{answer.body}</CodeBlock>
          {answer.body.length >= SHOWN_BYTES ? (
            <p className="text-xs text-muted">{t("docs.api.truncated")}</p>
          ) : null}
        </div>
      ) : null}
    </form>
  );
}

function OperationBody(props: {
  op: Operation;
  signedIn: boolean;
  origin: string;
  values: Values;
  onChange: (key: string, value: string) => void;
}) {
  const { t, label } = useApp();
  const { op } = props;
  const columns: Column<Parameter>[] = [
    { id: "name", header: t("docs.api.paramName"), mono: true, cell: (row) => row.name },
    { id: "in", header: t("docs.api.paramIn"), cell: (row) => t(`docs.api.in.${row.in}`) },
    { id: "type", header: t("docs.api.paramType"), mono: true, cell: (row) => row.type },
    {
      id: "required",
      header: t("docs.api.paramRequired"),
      cell: (row) => (row.required ? t("common.yes") : t("common.no")),
    },
  ];
  return (
    <div className="flex flex-col gap-5 border-t border-line px-4 py-4">
      <dl className="grid gap-x-6 gap-y-2 text-[13px] leading-5 sm:grid-cols-[10rem_minmax(0,1fr)]">
        <dt className="font-medium text-muted">{t("docs.api.permission")}</dt>
        <dd className="font-mono text-fg" data-testid="api-permission">
          {op.permission === "" ? t("docs.api.noPermission") : op.permission}
        </dd>
        <dt className="font-medium text-muted">{t("docs.api.access")}</dt>
        <dd className="text-fg" data-testid="api-access">
          {label("docs.api.auth", op.auth, "docs.api.authOther")}
          {op.sessionOnly ? <span className="block text-muted">{t("docs.api.sessionOnly")}</span> : null}
        </dd>
      </dl>
      {op.parameters.length > 0 ? (
        <div className="flex flex-col gap-2">
          <h4 className="text-sm font-semibold text-fg">{t("docs.api.parameters")}</h4>
          <DataTable
            label={t("docs.api.parameters")}
            columns={columns}
            rows={op.parameters}
            rowKey={(row) => `${row.in}:${row.name}`}
          />
        </div>
      ) : null}
      {op.body ? (
        <div className="flex flex-col gap-2">
          <h4 className="text-sm font-semibold text-fg">
            {t("docs.api.body")}
            {op.bodyRequired ? null : (
              <span className="font-normal text-muted"> ({t("common.optional")})</span>
            )}
          </h4>
          <SchemaTree node={op.body} testId="api-body" />
        </div>
      ) : null}
      <div className="flex flex-col gap-3">
        <h4 className="text-sm font-semibold text-fg">{t("docs.api.responses")}</h4>
        <ul className="flex flex-col gap-3" data-testid="api-responses">
          {op.responses.map((response) => (
            <li
              key={response.status}
              className="flex flex-col gap-1.5"
              data-testid={`api-response-${response.status}`}
            >
              <p className="flex flex-wrap items-center gap-2 text-[13px] leading-5">
                <Badge tone={Number(response.status) >= 400 ? "bad" : "ok"}>{response.status}</Badge>
                <span className="text-fg">{response.description}</span>
                {response.media
                  .filter((media) => media !== "application/json")
                  .map((media) => (
                    <code key={media} className="font-mono text-xs text-muted">
                      {media}
                    </code>
                  ))}
              </p>
              {response.codes.length > 0 ? (
                <p className="font-mono text-xs break-words text-muted" data-testid="api-codes">
                  {response.codes.join(" · ")}
                </p>
              ) : null}
              {response.schema ? <SchemaTree node={response.schema} /> : null}
            </li>
          ))}
        </ul>
      </div>
      <div className="flex flex-col gap-2">
        <h4 className="text-sm font-semibold text-fg">{t("docs.api.curl")}</h4>
        <p className="text-[13px] leading-5 text-muted">
          {op.auth === "public"
            ? t("docs.api.curlPublic")
            : op.keyAllowed
              ? t("docs.api.curlKey")
              : t("docs.api.curlSession")}
        </p>
        <div data-testid="api-curl">
          <CodeBlock label={t("docs.api.curl")}>{curl(op, props.origin, props.values)}</CodeBlock>
        </div>
      </div>
      {canTry(op) ? (
        <div className="flex flex-col gap-2">
          <h4 className="text-sm font-semibold text-fg">{t("docs.api.try")}</h4>
          {props.signedIn || op.auth === "public" ? (
            <TryIt op={op} values={props.values} onChange={props.onChange} />
          ) : (
            <p className="text-[13px] text-muted" data-testid="api-try-signin">
              {t("docs.api.trySignIn")}
            </p>
          )}
        </div>
      ) : null}
    </div>
  );
}

function OperationItem(props: {
  op: Operation;
  signedIn: boolean;
  origin: string;
  values: Values;
  onChange: (key: string, value: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const { op } = props;
  return (
    <li>
      <details
        className="rounded-lg border border-line bg-surface shadow-sm"
        onToggle={(event) => setOpen(event.currentTarget.open)}
        data-testid={`api-op-${op.id}`}
      >
        <summary className="flex min-h-11 cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 rounded-lg px-4 py-2 hover:bg-raised">
          <MethodBadge method={op.method} />
          <code className="min-w-0 font-mono text-[13px] break-all text-fg">{op.path}</code>
          <span className="min-w-0 text-[13px] text-muted">{op.summary}</span>
        </summary>
        {open ? (
          <OperationBody
            op={op}
            signedIn={props.signedIn}
            origin={props.origin}
            values={props.values}
            onChange={props.onChange}
          />
        ) : null}
      </details>
    </li>
  );
}

export function ApiReference(props: { signedIn: boolean }) {
  const { t, number } = useApp();
  const [load, setLoad] = useState<Load>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [query, setQuery] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});

  useEffect(() => {
    const controller = new AbortController();
    fetch(DOCUMENT_JSON, {
      credentials: "same-origin",
      mode: "same-origin",
      redirect: "error",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) {
          throw new ApiError(response.status, `HTTP_${response.status}`);
        }
        const body: unknown = await response.json();
        if (!isDocument(body)) {
          throw new ApiError(response.status, "DOCUMENT_INVALID");
        }
        setLoad({ state: "ready", doc: body, origin: window.location.origin });
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setLoad({
            state: "failed",
            error: error instanceof ApiError ? error : new ApiError(0, "CONTROL_UNAVAILABLE"),
          });
        }
      });
    return () => controller.abort();
  }, [attempt]);

  const all = useMemo(() => (load.state === "ready" ? operations(load.doc) : []), [load]);
  const shown = useMemo(
    () =>
      load.state === "ready"
        ? groups(
            load.doc,
            all.filter((op) => matches(op, query)),
          )
        : [],
    [load, all, query],
  );
  const count = shown.reduce((sum, group) => sum + group.operations.length, 0);
  const change = (key: string, value: string) => setValues((current) => ({ ...current, [key]: value }));

  return (
    <DocFrame signedIn={props.signedIn} title={t("docs.api.title")} lead={t("docs.api.lead")}>
      <Section title={t("docs.api.download")}>
        <Para>{t("docs.api.downloadLead")}</Para>
        <p className="flex flex-wrap gap-2">
          <a
            href={DOCUMENT_JSON}
            download="management-v1.json"
            className="inline-flex min-h-9 items-center gap-2 rounded-md border border-line bg-surface px-3.5 py-1.5 text-sm font-medium text-fg shadow-sm hover:bg-raised"
            data-testid="api-download-json"
          >
            <Icon name="down" />
            {t("docs.api.json")}
          </a>
          <a
            href={DOCUMENT_YAML}
            download="management-v1.yaml"
            className="inline-flex min-h-9 items-center gap-2 rounded-md border border-line bg-surface px-3.5 py-1.5 text-sm font-medium text-fg shadow-sm hover:bg-raised"
            data-testid="api-download-yaml"
          >
            <Icon name="down" />
            {t("docs.api.yaml")}
          </a>
        </p>
      </Section>
      <Section title={t("docs.api.endpoints")}>
        {load.state === "loading" ? <LoadingState label={t("docs.api.loading")} /> : null}
        {load.state === "failed" ? (
          <ErrorState
            error={load.error}
            onRetry={() => {
              setLoad({ state: "loading" });
              setAttempt((n) => n + 1);
            }}
          />
        ) : null}
        {load.state === "ready" ? (
          <div className="flex flex-col gap-6">
            <div className="flex flex-col gap-1">
              <TextField
                label={t("docs.api.search")}
                hint={t("docs.api.searchHint")}
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                autoComplete="off"
                spellCheck={false}
                testId="api-search"
              />
              <p className="text-xs text-muted" aria-live="polite" data-testid="api-count">
                {t("docs.api.count", { n: number(count) })}
              </p>
            </div>
            {shown.length === 0 ? <EmptyState title={t("docs.api.empty")} testId="api-empty" /> : null}
            {shown.map((group) => (
              <section key={group.tag} className="flex flex-col gap-3" data-testid={`api-group-${group.tag}`}>
                <div className="flex flex-col gap-0.5">
                  <h3 className="text-base font-semibold text-fg">{group.tag}</h3>
                  {group.description !== "" ? (
                    <p className="text-[13px] text-muted">{group.description}</p>
                  ) : null}
                </div>
                <ul className="flex flex-col gap-2">
                  {group.operations.map((op) => (
                    <OperationItem
                      key={`${op.method} ${op.path}`}
                      op={op}
                      signedIn={props.signedIn}
                      origin={load.origin}
                      values={values}
                      onChange={change}
                    />
                  ))}
                </ul>
              </section>
            ))}
          </div>
        ) : null}
      </Section>
    </DocFrame>
  );
}
