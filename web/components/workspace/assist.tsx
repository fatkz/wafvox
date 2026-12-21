"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { Checkbox, Icon, StateBadge } from "@/components/kit";
import { useToast } from "@/components/toast";
import { Badge, Button, ErrorNotice, FieldAction, FieldRow, Notice } from "@/components/ui";
import { SelectField, TextAreaField, TextField } from "@/components/ui";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import type { Key } from "@/lib/i18n";
import type { AssistResult, Finding, ParamRef, PolicyParam, PolicyRoute, Probe } from "@/lib/api/types";
import { adoptSuggestion, modelState } from "@/lib/views/model-suggestion";
import type { Difference, FieldChange, ModelState } from "@/lib/views/model-suggestion";
import {
  MAX_HAND_PARAMS,
  PARAM_PLACES,
  PARAM_TYPES,
  ROUTE_METHODS,
  assistRequest,
  editedRow,
  emptyRow,
  groupRouteId,
  idProblem,
  leftOut,
  mergedParams,
  missingPlaceholders,
  paramList,
  pathProblem,
  rowIssues,
  rowsValid,
  toggleMethod,
} from "@/lib/views/route-group";
import type { ListedParam, ParamRow, ParamSource, RowIssues } from "@/lib/views/route-group";

const EXAMPLE = { id: "search-v1", path: "/search", methods: ["GET"] };

const SOURCE_TEXT: Record<ParamSource, Key> = {
  text: "endpoints.assist.sourceText",
  hand: "endpoints.assist.sourceHand",
  model: "endpoints.assist.sourceModel",
};

const SOURCE_TONE = { text: "neutral", hand: "info", model: "warn" } as const;

const REASON_TEXT = {
  off: "endpoints.assist.modelOff",
  setup: "endpoints.assist.modelSetup",
  cap: "endpoints.assist.modelCap",
  unsupported: "endpoints.assist.modelUnsupported",
  failed: "endpoints.assist.modelFailed",
} as const;

const FIELD_TEXT: Partial<Record<FieldChange["field"], Key>> = {
  type: "endpoints.type",
  limits: "endpoints.assist.modelLimits",
  values: "endpoints.assist.values",
  checks: "endpoints.assist.modelChecks",
};

export function probeFor(route: PolicyRoute): Probe {
  return {
    name: route.id,
    method: route.method,
    path: route.path.replace(/\{[^}]+\}/g, "1"),
    query: (route.query ?? [])
      .filter((param) => param.required)
      .map((param) => ({
        name: param.name,
        value: param.type === "string" ? "example" : String(param.minimum ?? 1),
      })),
  };
}

export function probeLine(probe: Probe): string {
  const query = probe.query.map((pair) => `${pair.name}=${pair.value}`).join("&");
  return `${probe.method} ${probe.path}${query === "" ? "" : `?${query}`}`;
}

export function constraints(param: PolicyParam): string {
  return constraintParts(param).join(" · ");
}

export function constraintParts(param: PolicyParam): string[] {
  const parts: string[] = [];
  for (const key of ["min_length", "max_length", "minimum", "maximum"] as const) {
    if (param[key] !== undefined) {
      parts.push(`${key}=${param[key]}`);
    }
  }
  if (param.enum && param.enum.length > 0) {
    parts.push(`enum=${param.enum.join("|")}`);
  }
  if (param.pattern) {
    parts.push(`pattern=${param.pattern}`);
  }
  if (param.deny && param.deny.length > 0) {
    parts.push(`deny=${param.deny.join("|")}`);
  }
  return parts;
}

function Findings(props: { items: Finding[]; icon: "check" | "alert"; tone: string }) {
  return (
    <ul className="flex flex-col gap-1 text-sm text-fg">
      {props.items.map((item, index) => (
        <li key={`${item.start}-${index}`} className="flex items-start gap-2">
          <Icon name={props.icon} className={`mt-0.5 ${props.tone}`} />
          <span>
            {item.text}
            <span className="text-muted"> · {item.detail}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

function DifferenceLine(props: { item: Difference }) {
  const { t, label } = useApp();
  const { item } = props;
  const shown = (change: FieldChange, value: string) => {
    if (change.field === "type") {
      return label("paramType", value);
    }
    if (change.field === "required") {
      return t(value === "true" ? "endpoints.assist.paramRequired" : "endpoints.assist.modelOptional");
    }
    if (change.field === "multi") {
      return t(value === "true" ? "endpoints.assist.modelSeveral" : "endpoints.assist.modelSingle");
    }
    return value === "" ? t("endpoints.assist.modelNone") : value;
  };
  if ("before" in item) {
    return (
      <>
        <span className="font-medium">{t(item.kind === "method" ? "scope.method" : "scope.path")}: </span>
        <code className="break-all">{item.before}</code>
        {" → "}
        <code className="break-all">{item.after}</code>
      </>
    );
  }
  if (item.kind === "changed") {
    return (
      <>
        <code className="font-semibold break-all">{`${item.in}.${item.name}`}</code>
        {item.changes.map((change) => {
          const name = FIELD_TEXT[change.field];
          return (
            <span key={change.field} className="text-muted" data-field={change.field}>
              {` · ${name ? `${t(name)}: ` : ""}${shown(change, change.before)} → ${shown(change, change.after)}`}
            </span>
          );
        })}
      </>
    );
  }
  const limits = constraints(item.param);
  return (
    <>
      <Badge tone={item.kind === "added" ? "ok" : "warn"}>
        {t(item.kind === "added" ? "endpoints.assist.modelAdded" : "endpoints.assist.modelMissing")}
      </Badge>{" "}
      <code className="font-semibold break-all">{`${item.in}.${item.param.name}`}</code>
      {item.kind === "added" ? (
        <span className="text-muted">
          {` · ${label("paramType", item.param.type)}`}
          {item.param.required ? ` · ${t("endpoints.assist.paramRequired")}` : ""}
          {limits === "" ? "" : ` · ${limits}`}
        </span>
      ) : null}
    </>
  );
}

function ModelBlock(props: {
  state: Exclude<ModelState, { kind: "none" }>;
  disabled: boolean;
  onUse: (route: PolicyRoute) => void;
}) {
  const { t } = useApp();
  const { state } = props;
  return (
    <section
      className="flex flex-col gap-2 rounded-lg border border-line bg-surface p-4"
      data-testid="assist-model"
      data-state={state.kind}
    >
      <div className="flex flex-col gap-0.5">
        <h3 className="text-sm font-semibold text-fg">{t("endpoints.assist.modelTitle")}</h3>
        <p className="text-xs text-muted">{t("endpoints.assist.modelLead")}</p>
      </div>
      {state.kind === "reason" ? (
        <p className="text-sm text-fg" data-testid="assist-model-reason" data-code={state.code}>
          {t(REASON_TEXT[state.reason])}
          {state.code === "" ? null : (
            <code className="text-xs break-all text-muted">{` ${state.code}`}</code>
          )}
        </p>
      ) : null}
      {state.kind === "refused" ? (
        <p className="text-sm break-words text-fg" data-testid="assist-model-reason" data-code="">
          {t("endpoints.assist.modelRefused", { detail: state.detail })}
        </p>
      ) : null}
      {state.kind === "suggestion" && state.differences.length === 0 ? (
        <p className="text-sm text-fg" data-testid="assist-model-same">
          {t("endpoints.assist.modelSame")}
        </p>
      ) : null}
      {state.kind === "suggestion" && state.differences.length > 0 ? (
        <>
          <ul className="flex flex-col gap-1.5" data-testid="assist-model-differences">
            {state.differences.map((item, index) => (
              <li
                key={`${item.kind}.${index}`}
                className="text-xs text-fg"
                data-testid="assist-model-difference"
                data-kind={item.kind}
              >
                <DifferenceLine item={item} />
              </li>
            ))}
          </ul>
          <div>
            <Button
              disabled={props.disabled}
              onClick={() => props.onUse(state.route)}
              data-testid="assist-model-use"
            >
              {t("endpoints.assist.modelUse")}
            </Button>
          </div>
        </>
      ) : null}
    </section>
  );
}

function ParamEditor(props: {
  item: ListedParam;
  issues: RowIssues;
  attempted: boolean;
  disabled: boolean;
  onEdit: (patch: Partial<ParamRow>) => void;
  onRemove: () => void;
}) {
  const { t, label } = useApp();
  const { row } = props.item;
  const text = row.type === "string";
  const flag = row.type === "boolean";
  const issue = (code: string | undefined) =>
    code !== undefined && (props.attempted || code !== "nameRequired")
      ? label("paramIssue", code)
      : undefined;
  return (
    <li
      className="flex flex-col gap-2 rounded-lg border border-line p-3"
      data-testid="assist-param"
      data-source={props.item.source}
      data-param={`${row.in}.${row.name.trim()}`}
    >
      <div>
        <Badge tone={SOURCE_TONE[props.item.source]}>{t(SOURCE_TEXT[props.item.source])}</Badge>
      </div>
      <FieldRow className="@md:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
        <TextField
          label={t("endpoints.assist.paramName")}
          value={row.name}
          maxLength={128}
          spellCheck={false}
          autoCapitalize="none"
          disabled={props.disabled}
          error={issue(props.issues.name)}
          onChange={(event) => props.onEdit({ name: event.target.value })}
          testId="assist-param-name"
        />
        <SelectField
          label={t("endpoints.assist.paramIn")}
          value={row.in}
          disabled={props.disabled}
          onChange={(event) => {
            const place = PARAM_PLACES.find((item) => item === event.target.value);
            if (place) props.onEdit({ in: place });
          }}
          testId="assist-param-in"
        >
          {PARAM_PLACES.map((place) => (
            <option key={place} value={place}>
              {label("paramPlace", place)}
            </option>
          ))}
        </SelectField>
        <SelectField
          label={t("endpoints.type")}
          value={row.type}
          disabled={props.disabled}
          onChange={(event) => props.onEdit({ type: event.target.value, min: "", max: "" })}
          testId="assist-param-type"
        >
          {PARAM_TYPES.map((type) => (
            <option key={type} value={type}>
              {label("paramType", type)}
            </option>
          ))}
        </SelectField>
        <FieldAction>
          <Checkbox
            checked={row.required}
            disabled={props.disabled}
            onChange={(required) => props.onEdit({ required })}
            label={t("endpoints.assist.paramRequired")}
            testId="assist-param-required"
          />
        </FieldAction>
        <TextField
          label={t("endpoints.assist.values")}
          optional
          value={flag ? "" : row.values}
          placeholder={t("endpoints.assist.valuesHint")}
          spellCheck={false}
          disabled={props.disabled || flag}
          error={issue(props.issues.values)}
          onChange={(event) => props.onEdit({ values: event.target.value })}
          testId="assist-param-values"
        />
        <TextField
          label={t(text ? "endpoints.assist.minLength" : "endpoints.assist.minimum")}
          value={flag ? "" : row.min}
          inputMode="numeric"
          maxLength={16}
          placeholder={t("endpoints.assist.noLimit")}
          disabled={props.disabled || flag}
          error={issue(props.issues.min)}
          onChange={(event) => props.onEdit({ min: event.target.value })}
          testId="assist-param-min"
        />
        <TextField
          label={t(text ? "endpoints.assist.maxLength" : "endpoints.assist.maximum")}
          value={flag ? "" : row.max}
          inputMode="numeric"
          maxLength={16}
          placeholder={t("endpoints.assist.noLimit")}
          disabled={props.disabled || flag}
          error={issue(props.issues.max)}
          onChange={(event) => props.onEdit({ max: event.target.value })}
          testId="assist-param-max"
        />
        <FieldAction>
          <Button
            disabled={props.disabled}
            onClick={props.onRemove}
            aria-label={t("endpoints.assist.paramRemove", {
              name: row.name.trim() === "" ? t("endpoints.assist.paramUnnamed") : row.name.trim(),
            })}
            data-testid="assist-param-remove"
          >
            {t("common.remove")}
          </Button>
        </FieldAction>
      </FieldRow>
    </li>
  );
}

export function AssistForm(props: {
  site: string;
  revision: number;
  mode: "observe" | "enforce";
  onSaved: () => void;
  onBack?: () => void;
  onStale?: () => void;
}) {
  const { t, label } = useApp();
  const toast = useToast();
  const [id, setId] = useState(EXAMPLE.id);
  const [path, setPath] = useState(EXAMPLE.path);
  const [methods, setMethods] = useState<string[]>(EXAMPLE.methods);
  const [text, setText] = useState("");
  const [rows, setRows] = useState<ParamRow[]>([]);
  const [removed, setRemoved] = useState<ParamRef[]>([]);
  const [serial, setSerial] = useState(1);
  const [attempted, setAttempted] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const [checked, setChecked] = useState<{ key: string; result: AssistResult } | null>(null);

  const request = assistRequest({ text, id, path, methods, rows, removed });
  const key = JSON.stringify(request);
  const result = checked?.result ?? null;
  const fresh = checked !== null && checked.key === key;
  const stated = result?.draft ?? null;
  const listed = paramList(stated, removed, rows);
  const dropped = leftOut(stated, removed, rows);
  const preview = mergedParams(stated, removed, rows);
  const missing = missingPlaceholders(path, preview);
  const pathIssue = pathProblem(path);
  const idIssue = idProblem(id, methods);
  const valid = pathIssue === "" && idIssue === "" && methods.length > 0 && rowsValid(rows);
  const answers = fresh ? (result?.routes ?? []) : [];
  const ready = answers.flatMap((item) => (item.route ? [{ ...item.route, mode: props.mode }] : []));
  const savable = answers.length > 0 && ready.length === answers.length;
  const understood = result?.draft.understood ?? [];
  const unsupported = result?.draft.unsupported ?? [];
  const response = result?.draft.response ?? [];
  const locked = busy === "save";
  const model = fresh ? modelState(result, path.trim()) : null;

  function fieldIssue(code: string, value: string) {
    if (code === "" || (!attempted && value.trim() === "")) {
      return undefined;
    }
    return t(
      code === "pathRequired"
        ? "endpoints.assist.pathRequired"
        : code === "pathInvalid"
          ? "endpoints.assist.pathInvalid"
          : code === "idRequired"
            ? "endpoints.assist.idRequired"
            : "endpoints.assist.idInvalid",
    );
  }

  function edit(item: ListedParam, patch: Partial<ParamRow>) {
    const next = editedRow(item.row, patch);
    if (item.source !== "text") {
      setRows(rows.map((row) => (row.key === next.key ? next : row)));
      return;
    }
    setRows([...rows, next]);
    if (next.origin !== null) {
      setRemoved([...removed, next.origin]);
    }
  }

  function adopt(route: PolicyRoute) {
    const adopted = adoptSuggestion(route, stated);
    setRows(adopted.rows);
    setRemoved(adopted.removed);
    setPath(adopted.path);
    if (ROUTE_METHODS.some((method) => method === adopted.method)) {
      setMethods(toggleMethod(methods, adopted.method, true));
    }
  }

  function remove(item: ListedParam) {
    if (item.source !== "text") {
      setRows(rows.filter((row) => row.key !== item.row.key));
    } else if (item.row.origin !== null) {
      setRemoved([...removed, item.row.origin]);
    }
  }

  function add(change: Partial<ParamRow>) {
    setRows([...rows, { ...emptyRow(`hand:${serial}`), ...change }]);
    setSerial(serial + 1);
  }

  function fillExample() {
    setId(EXAMPLE.id);
    setPath(EXAMPLE.path);
    setMethods(EXAMPLE.methods);
    setText(t("endpoints.assist.example"));
    setRows([]);
    setRemoved([]);
  }

  async function check(event: FormEvent) {
    event.preventDefault();
    setAttempted(true);
    if (!valid) {
      return;
    }
    setBusy("check");
    setError(undefined);
    try {
      setChecked({ key, result: await api.policy.assist(props.site, request) });
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }

  async function save() {
    setBusy("save");
    setError(undefined);
    try {
      await api.policy.putRoutes(props.site, props.revision, ready);
      toast(
        "ok",
        ready.length === 1
          ? t("endpoints.assist.saved")
          : t("endpoints.assist.savedGroup", { n: ready.length }),
      );
      props.onSaved();
    } catch (failure) {
      setError(failure);
      if (isApiError(failure, "DRAFT_CHANGED")) {
        props.onStale?.();
      }
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="@container flex flex-col gap-4" data-testid="assist">
      <div className="grid gap-6 @4xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <form onSubmit={check} noValidate className="flex min-w-0 flex-col gap-5" data-testid="assist-form">
          <section className="flex flex-col gap-3">
            <h3 className="text-sm font-semibold text-fg">{t("endpoints.assist.endpointTitle")}</h3>
            <FieldRow className="@md:grid-cols-2">
              <TextField
                label={t("scope.path")}
                hint={t("endpoints.assist.pathHint")}
                error={fieldIssue(pathIssue, path)}
                value={path}
                maxLength={512}
                required
                spellCheck={false}
                autoCapitalize="none"
                disabled={locked}
                onChange={(event) => setPath(event.target.value)}
                testId="assist-path"
              />
              <TextField
                label={t("endpoints.routeId")}
                hint={t("endpoints.assist.idHint")}
                error={fieldIssue(idIssue, id)}
                value={id}
                maxLength={63}
                required
                spellCheck={false}
                autoCapitalize="none"
                disabled={locked}
                onChange={(event) => setId(event.target.value)}
                testId="assist-id"
              />
            </FieldRow>
            <fieldset className="flex flex-col gap-1" data-testid="assist-methods">
              <legend className="text-[13px] leading-5 font-medium text-fg">
                {t("endpoints.assist.methods")}
              </legend>
              <div className="flex flex-wrap gap-x-5 gap-y-1">
                {ROUTE_METHODS.map((method) => (
                  <Checkbox
                    key={method}
                    checked={methods.includes(method)}
                    disabled={locked}
                    onChange={(on) => setMethods(toggleMethod(methods, method, on))}
                    label={<span className="font-mono text-xs font-medium">{method}</span>}
                    testId={`assist-method-${method}`}
                  />
                ))}
              </div>
              {methods.length === 0 ? (
                <p
                  className="text-xs font-medium text-bad-fg"
                  role="alert"
                  data-testid="assist-methods-error"
                >
                  {t("endpoints.assist.methodsError")}
                </p>
              ) : null}
            </fieldset>
          </section>

          <div className="flex flex-col gap-2">
            <TextAreaField
              label={t("endpoints.assist.text")}
              optional
              hint={t("endpoints.assist.textHint")}
              value={text}
              maxLength={2000}
              rows={4}
              disabled={locked}
              onChange={(event) => setText(event.target.value)}
              testId="assist-text"
            />
            <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
              <Button
                disabled={locked}
                onClick={fillExample}
                className="min-h-8 px-2.5 text-xs"
                data-testid="assist-example"
              >
                {t("endpoints.assist.exampleUse")}
              </Button>
              <details className="min-w-0 flex-1 basis-48 text-xs text-fg" data-testid="assist-how">
                <summary className="min-h-8 cursor-pointer leading-8 font-medium text-link">
                  {t("endpoints.assist.howTitle")}
                </summary>
                <ol className="flex list-decimal flex-col gap-1 pl-5">
                  <li>{t("endpoints.assist.howPath")}</li>
                  <li>{t("endpoints.assist.howParams")}</li>
                  <li>{t("endpoints.assist.howCheck")}</li>
                </ol>
                <p className="mt-1.5">
                  <span className="font-medium">{t("endpoints.assist.exampleTitle")}: </span>
                  <span data-testid="assist-example-text">{t("endpoints.assist.example")}</span>
                </p>
              </details>
            </div>
          </div>

          <section className="@container flex flex-col gap-3" data-testid="assist-params">
            <div className="flex flex-col gap-1">
              <h3 className="text-sm font-semibold text-fg">{t("endpoints.assist.paramsTitle")}</h3>
              {listed.length > 0 ? (
                <p className="text-xs text-muted">{t("endpoints.assist.paramsLead")}</p>
              ) : null}
            </div>
            {listed.length === 0 ? (
              <p className="text-sm text-muted" data-testid="assist-params-empty">
                {t("endpoints.assist.paramsEmpty")}
              </p>
            ) : (
              <ul className="flex flex-col gap-3">
                {listed.map((item) => (
                  <ParamEditor
                    key={item.row.key}
                    item={item}
                    issues={item.source === "text" ? {} : rowIssues(item.row, rows)}
                    attempted={attempted}
                    disabled={locked}
                    onEdit={(patch) => edit(item, patch)}
                    onRemove={() => remove(item)}
                  />
                ))}
              </ul>
            )}
            {missing.map((name) => (
              <Notice key={name} tone="warn" testId="assist-path-missing">
                <p>{t("endpoints.assist.pathParamMissing", { name })}</p>
                <div className="mt-2">
                  <Button
                    disabled={locked || rows.length >= MAX_HAND_PARAMS}
                    onClick={() => add({ in: "path", name, required: true })}
                    data-testid="assist-path-add"
                  >
                    {t("endpoints.assist.pathParamAdd", { name })}
                  </Button>
                </div>
              </Notice>
            ))}
            {dropped.length > 0 ? (
              <div
                className="flex flex-wrap items-center gap-2 text-sm text-fg"
                data-testid="assist-left-out"
              >
                <span>{t("endpoints.assist.leftOut")}</span>
                {dropped.map((ref) => (
                  <Button
                    key={`${ref.in}.${ref.name}`}
                    disabled={locked}
                    onClick={() =>
                      setRemoved(removed.filter((item) => item.in !== ref.in || item.name !== ref.name))
                    }
                    data-testid="assist-restore"
                  >
                    {t("endpoints.assist.restore", { name: `${ref.in}.${ref.name}` })}
                  </Button>
                ))}
              </div>
            ) : null}
            <div>
              <Button
                disabled={locked || rows.length >= MAX_HAND_PARAMS}
                onClick={() => add({})}
                data-testid="assist-param-add"
              >
                {t("endpoints.assist.paramAdd")}
              </Button>
            </div>
          </section>

          <div className="flex min-h-9 flex-wrap items-center gap-3">
            <Button
              type="submit"
              busy={busy === "check"}
              disabled={busy === "save"}
              data-testid="assist-suggest"
            >
              {t("endpoints.assist.suggest")}
            </Button>
            {attempted && !valid ? (
              <span
                className="text-xs font-medium text-bad-fg"
                role="alert"
                data-testid="assist-form-invalid"
              >
                {t("endpoints.assist.formInvalid")}
              </span>
            ) : null}
          </div>
        </form>

        <div className="flex min-w-0 flex-col gap-4 self-start @4xl:sticky @4xl:top-0">
          <section
            className="flex flex-col gap-3 rounded-lg border border-line bg-surface p-4"
            data-testid="assist-preview"
          >
            <h3 className="text-sm font-semibold text-fg">{t("endpoints.assist.previewTitle")}</h3>
            {methods.length === 0 ? (
              <p className="text-sm text-muted">{t("endpoints.assist.previewNoMethod")}</p>
            ) : (
              <>
                <p className="text-xs text-muted">
                  {t("endpoints.assist.previewLead", { mode: label("routeMode", props.mode) })}
                </p>
                <ul className="flex flex-col gap-2">
                  {methods.map((method) => {
                    const answer = answers.find((item) => item.method === method);
                    return (
                      <li
                        key={method}
                        className="flex flex-col gap-1 rounded-md border border-line p-2.5"
                        data-testid="assist-route"
                        data-method={method}
                        data-state={answer ? (answer.route ? "ready" : "refused") : "unchecked"}
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <code className="text-xs font-semibold break-all text-fg">
                            {`${method} ${path.trim() === "" ? "/" : path.trim()}`}
                          </code>
                          <StateBadge state={answer ? (answer.route ? "allow" : "block") : "neutral"}>
                            {t(
                              answer
                                ? answer.route
                                  ? "endpoints.assist.statusReady"
                                  : "endpoints.assist.statusRefused"
                                : "endpoints.assist.statusUnchecked",
                            )}
                          </StateBadge>
                          {answer?.route && answer.replaces ? (
                            <StateBadge state="review">{t("endpoints.assist.statusReplaces")}</StateBadge>
                          ) : null}
                        </div>
                        <p className="text-xs text-muted">
                          {t("endpoints.routeId")}:{" "}
                          <code className="break-all text-fg">
                            {answer?.id ?? groupRouteId(id.trim(), method, methods.length > 1)}
                          </code>
                        </p>
                        {answer && !answer.route ? (
                          <p className="text-xs font-medium text-bad-fg" data-testid="assist-route-error">
                            {answer.detail ?? ""}
                          </p>
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              </>
            )}
            <div className="flex flex-col gap-1.5">
              <h4 className="text-[13px] leading-5 font-medium text-fg">
                {t("endpoints.assist.previewParams")}
              </h4>
              {preview.length === 0 ? (
                <p className="text-sm text-muted">{t("endpoints.assist.paramsEmpty")}</p>
              ) : (
                <ul className="flex flex-col gap-1.5" data-testid="assist-preview-params">
                  {preview.map((item) => (
                    <li
                      key={`${item.in}.${item.param.name}.${item.source}`}
                      className="text-xs text-fg"
                      data-testid="assist-preview-param"
                    >
                      <code className="font-semibold break-all">{`${item.in}.${item.param.name}`}</code>
                      <span className="text-muted">
                        {` · ${label("paramType", item.param.type)}`}
                        {item.param.required ? ` · ${t("endpoints.assist.paramRequired")}` : ""}
                      </span>
                      {constraints(item.param) === "" ? null : (
                        <code className="break-all text-muted">{` · ${constraints(item.param)}`}</code>
                      )}
                      <span className="text-muted">{` · ${t(SOURCE_TEXT[item.source])}`}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            {response.length > 0 ? (
              <p className="text-xs text-muted" data-testid="assist-preview-response">
                {t("endpoints.assist.previewResponse")}:{" "}
                <code className="break-all text-fg">{response.join(", ")}</code>
              </p>
            ) : null}
          </section>

          {result ? (
            <div
              className="flex flex-col gap-3 rounded-lg border border-line bg-surface p-4"
              data-testid="assist-result"
            >
              {fresh ? (
                <Notice
                  tone={savable ? "ok" : "bad"}
                  title={t("endpoints.assist.checked", { ok: ready.length, total: answers.length })}
                  live="status"
                  testId="assist-checked"
                >
                  {savable ? null : t("endpoints.assist.fixHint")}
                </Notice>
              ) : (
                <Notice tone="warn" live="status" testId="assist-stale">
                  {t("endpoints.assist.stale")}
                </Notice>
              )}
              {understood.length > 0 ? (
                <>
                  <p className="text-sm font-semibold text-fg">
                    {t("endpoints.assist.understood", { n: understood.length })}
                  </p>
                  <Findings items={understood} icon="check" tone="text-ok-fg" />
                </>
              ) : null}
              {unsupported.length > 0 ? (
                <>
                  <p className="text-sm font-semibold text-fg">
                    {t("endpoints.assist.unsupported", { n: unsupported.length })}
                  </p>
                  <Findings items={unsupported} icon="alert" tone="text-warn-fg" />
                </>
              ) : null}
            </div>
          ) : null}

          {model && model.kind !== "none" ? (
            <ModelBlock state={model} disabled={busy !== ""} onUse={adopt} />
          ) : null}

          <ErrorNotice error={error} testId="assist-error" />
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="primary"
              busy={busy === "save"}
              disabled={!savable || busy === "check"}
              onClick={() => void save()}
              data-testid="assist-save"
            >
              {t("endpoints.assist.save")}
            </Button>
            {props.onBack ? (
              <Button disabled={busy === "save"} onClick={props.onBack} data-testid="assist-back">
                {t("endpoints.assist.back")}
              </Button>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
