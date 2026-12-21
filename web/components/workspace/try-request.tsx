"use client";

import { useRef, useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { StateBadge } from "@/components/kit";
import { useSession } from "@/components/session";
import {
  Button,
  Card,
  ErrorNotice,
  Fact,
  Facts,
  FieldAction,
  FieldRow,
  Notice,
  SelectField,
  TextAreaField,
  TextField,
} from "@/components/ui";
import { probeFor } from "@/components/workspace/assist";
import { useResource } from "@/components/workspace/context";
import { api } from "@/lib/api/browser";
import type { PolicyDraft, Probe, Simulated, TrySample, Verdict } from "@/lib/api/types";
import { SCOPE_METHODS } from "@/lib/api/validate";
import { can } from "@/lib/permissions";

type BodyKind = "none" | "json" | "form";

interface Row {
  key: number;
  name: string;
  value: string;
}

type Invalid = "" | "path" | "header" | "json" | "form";

const JSON_MEDIA = "application/json";
const FORM_MEDIA = "application/x-www-form-urlencoded";
const HEADER_NAME = /^[A-Za-z0-9-]{1,64}$/;
const RESERVED: Record<string, true> = { host: true, "content-type": true, "content-length": true };
const MAX_PATH = 2048;

let counter = 0;

function row(name = "", value = ""): Row {
  counter += 1;
  return { key: counter, name, value };
}

function formText(body: Record<string, unknown>): string {
  return Object.entries(body)
    .flatMap(([name, value]) =>
      (Array.isArray(value) ? value : [value]).map((item) => `${name}=${String(item ?? "")}`),
    )
    .join("\n");
}

function formBody(text: string): Record<string, string | string[]> | null {
  const out: Record<string, string | string[]> = {};
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (trimmed === "") {
      continue;
    }
    const at = trimmed.indexOf("=");
    if (at <= 0) {
      return null;
    }
    const name = trimmed.slice(0, at);
    const value = trimmed.slice(at + 1);
    const seen = out[name];
    out[name] = seen === undefined ? value : Array.isArray(seen) ? [...seen, value] : [seen, value];
  }
  return out;
}

function outcome(verdict: Verdict): string {
  return verdict.action === "allow" && verdict.would_action !== "" && verdict.would_action !== "allow"
    ? "observe"
    : verdict.action;
}

function VerdictCard(props: { title: string; verdict: Verdict | null; empty: string; testId: string }) {
  const { t, label } = useApp();
  const { verdict } = props;
  const none = t("common.none");
  return (
    <Card>
      <h3 className="mb-3 text-sm font-semibold text-fg">{props.title}</h3>
      {verdict === null ? (
        <p className="text-sm text-muted" data-testid={`${props.testId}-empty`}>
          {props.empty}
        </p>
      ) : (
        <Facts>
          <Fact label={t("endpoints.try.decision")} testId={`${props.testId}-action`}>
            <StateBadge
              state={
                outcome(verdict) === "observe" ? "observe" : verdict.action === "allow" ? "allow" : "block"
              }
            >
              {outcome(verdict) === "observe"
                ? t("endpoints.try.observed", { action: label("eventAction", verdict.would_action) })
                : label("eventAction", verdict.action)}
            </StateBadge>
          </Fact>
          <Fact label={t("endpoints.try.status")} testId={`${props.testId}-status`}>
            <span className="tabular">{verdict.client_status}</span>
          </Fact>
          <Fact label={t("endpoints.try.reason")} testId={`${props.testId}-reason`}>
            <code className="text-xs">{verdict.reason_code || none}</code>
          </Fact>
          <Fact label={t("endpoints.try.field")} testId={`${props.testId}-field`}>
            <code className="text-xs">{verdict.field || none}</code>
          </Fact>
          <Fact label={t("endpoints.try.rule")} testId={`${props.testId}-rule`}>
            <code className="text-xs">{verdict.rule_id || none}</code>
          </Fact>
          <Fact label={t("endpoints.try.route")} testId={`${props.testId}-route`}>
            <code className="text-xs">{verdict.route_id || t("endpoints.try.noRoute")}</code>
          </Fact>
        </Facts>
      )}
    </Card>
  );
}

function Pairs(props: {
  title: string;
  add: string;
  rows: Row[];
  onChange: (rows: Row[]) => void;
  testId: string;
}) {
  const { t } = useApp();
  const set = (key: number, change: Partial<Row>) =>
    props.onChange(props.rows.map((item) => (item.key === key ? { ...item, ...change } : item)));
  return (
    <fieldset className="flex flex-col gap-2" data-testid={props.testId}>
      <legend className="mb-1 text-[13px] font-medium text-fg">{props.title}</legend>
      {props.rows.map((item) => (
        <FieldRow key={item.key} className="sm:grid-cols-[minmax(0,12rem)_minmax(0,16rem)_auto]">
          <TextField
            label={t("endpoints.try.name")}
            value={item.name}
            maxLength={128}
            spellCheck={false}
            autoComplete="off"
            onChange={(event) => set(item.key, { name: event.target.value })}
            testId={`${props.testId}-name`}
          />
          <TextField
            label={t("endpoints.try.value")}
            value={item.value}
            maxLength={8192}
            spellCheck={false}
            autoComplete="off"
            onChange={(event) => set(item.key, { value: event.target.value })}
            testId={`${props.testId}-value`}
          />
          <FieldAction>
            <Button
              onClick={() => props.onChange(props.rows.filter((other) => other.key !== item.key))}
              data-testid={`${props.testId}-remove`}
            >
              {t("endpoints.try.remove")}
            </Button>
          </FieldAction>
        </FieldRow>
      ))}
      <div>
        <Button onClick={() => props.onChange([...props.rows, row()])} data-testid={`${props.testId}-add`}>
          {props.add}
        </Button>
      </div>
    </fieldset>
  );
}

export function TryRequest(props: { site: string; draft: PolicyDraft }) {
  const { t, time } = useApp();
  const { org } = useSession();
  const routes = props.draft.routes ?? [];
  const sampling = can(org, "audit.read");
  const samples = useResource(sampling ? `try-samples:${props.site}` : null, (signal) =>
    api.policy.trySamples(props.site, signal),
  );
  const [start, setStart] = useState("");
  const [method, setMethod] = useState("GET");
  const [path, setPath] = useState("/");
  const [query, setQuery] = useState<Row[]>([]);
  const [headers, setHeaders] = useState<Row[]>([]);
  const [bodyKind, setBodyKind] = useState<BodyKind>("none");
  const [bodyText, setBodyText] = useState("");
  const [masked, setMasked] = useState(false);
  const [invalid, setInvalid] = useState<Invalid>("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [result, setResult] = useState<Simulated | null>(null);
  const ticket = useRef(0);
  const recent: TrySample[] = samples.error === undefined ? (samples.data ?? []) : [];

  function load(probe: Probe, fromSample: boolean, redacted: boolean) {
    setMethod(probe.method);
    setPath(probe.path);
    setQuery(probe.query.map((pair) => row(pair.name, pair.value)));
    setHeaders(Object.entries(probe.headers ?? {}).map(([name, value]) => row(name, value)));
    if (probe.body === undefined || probe.body === null) {
      setBodyKind("none");
      setBodyText("");
    } else if (probe.content_type === FORM_MEDIA) {
      setBodyKind("form");
      setBodyText(formText(probe.body));
    } else {
      setBodyKind("json");
      setBodyText(JSON.stringify(probe.body, null, 2));
    }
    setMasked(fromSample && redacted);
    ticket.current += 1;
    setBusy(false);
    setResult(null);
    setInvalid("");
    setError(undefined);
  }

  function choose(value: string) {
    setStart(value);
    if (value.startsWith("route:")) {
      const route = routes.find((item) => `route:${item.id}` === value);
      if (route) {
        load(probeFor(route), false, false);
      }
    } else if (value.startsWith("sample:")) {
      const sample = recent.find((item) => `sample:${item.id}` === value);
      if (sample) {
        load(sample.request, true, sample.redactions > 0 || sample.truncated);
      }
    }
  }

  function build(): Probe | Invalid {
    const trimmed = path.trim();
    if (!trimmed.startsWith("/") || /[?#]/.test(trimmed) || trimmed.length > MAX_PATH) {
      return "path";
    }
    const probe: Probe = {
      method,
      path: trimmed,
      query: query.filter((item) => item.name !== "").map((item) => ({ name: item.name, value: item.value })),
    };
    const named = headers.filter((item) => item.name !== "");
    if (named.length > 0) {
      const out: Record<string, string> = {};
      for (const item of named) {
        if (
          !HEADER_NAME.test(item.name) ||
          Object.hasOwn(RESERVED, item.name.toLowerCase()) ||
          /[\r\n\0]/.test(item.value)
        ) {
          return "header";
        }
        out[item.name] = item.value;
      }
      probe.headers = out;
    }
    if (bodyKind === "json") {
      let parsed: unknown;
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        return "json";
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        return "json";
      }
      probe.body = parsed as Record<string, unknown>;
      probe.content_type = JSON_MEDIA;
    } else if (bodyKind === "form") {
      const parsed = formBody(bodyText);
      if (parsed === null) {
        return "form";
      }
      probe.body = parsed;
      probe.content_type = FORM_MEDIA;
    }
    return probe;
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const probe = build();
    if (typeof probe === "string") {
      setInvalid(probe);
      return;
    }
    setInvalid("");
    setBusy(true);
    setError(undefined);
    ticket.current += 1;
    const own = ticket.current;
    try {
      const answer = (await api.policy.simulate(props.site, [probe]))[0] ?? null;
      if (own === ticket.current) {
        setResult(answer);
      }
    } catch (failure) {
      if (own === ticket.current) {
        setResult(null);
        setError(failure);
      }
    } finally {
      if (own === ticket.current) {
        setBusy(false);
      }
    }
  }

  return (
    <div className="flex flex-col gap-4" data-testid="try-request">
      <p className="text-sm text-muted">{t("endpoints.try.lead")}</p>
      <form
        onSubmit={submit}
        noValidate
        autoComplete="off"
        className="flex flex-col gap-4"
        data-testid="try-form"
      >
        <div className="w-full max-w-xl">
          <SelectField
            label={t("endpoints.try.start")}
            value={start}
            onChange={(event) => choose(event.target.value)}
            testId="try-start"
          >
            <option value="">{t("endpoints.try.startBlank")}</option>
            {routes.length > 0 ? (
              <optgroup label={t("endpoints.try.startRoutes")}>
                {routes.map((route) => (
                  <option key={route.id} value={`route:${route.id}`}>
                    {`${route.method} ${route.path} · ${route.id}`}
                  </option>
                ))}
              </optgroup>
            ) : null}
            {recent.length > 0 ? (
              <optgroup label={t("endpoints.try.startSamples")}>
                {recent.map((sample) => (
                  <option key={sample.id} value={`sample:${sample.id}`}>
                    {t("endpoints.try.sampleOption", {
                      route: sample.route_id,
                      field: sample.field.name,
                      at: time(sample.at),
                    })}
                  </option>
                ))}
              </optgroup>
            ) : null}
          </SelectField>
        </div>
        {masked ? (
          <Notice tone="info" testId="try-masked">
            {t("endpoints.try.masked")}
          </Notice>
        ) : null}
        <FieldRow className="sm:grid-cols-[8rem_minmax(0,32rem)]">
          <SelectField
            label={t("endpoints.try.method")}
            value={method}
            onChange={(event) => setMethod(event.target.value)}
            testId="try-method"
          >
            {SCOPE_METHODS.map((item) => (
              <option key={item} value={item}>
                {item}
              </option>
            ))}
          </SelectField>
          <TextField
            label={t("endpoints.try.path")}
            hint={t("endpoints.try.pathHint")}
            error={invalid === "path" ? t("endpoints.try.invalid.path") : undefined}
            value={path}
            maxLength={MAX_PATH}
            spellCheck={false}
            onChange={(event) => setPath(event.target.value)}
            testId="try-path"
          />
        </FieldRow>
        <Pairs
          title={t("endpoints.try.query")}
          add={t("endpoints.try.addQuery")}
          rows={query}
          onChange={setQuery}
          testId="try-query"
        />
        <Pairs
          title={t("endpoints.try.headers")}
          add={t("endpoints.try.addHeader")}
          rows={headers}
          onChange={setHeaders}
          testId="try-header"
        />
        {invalid === "header" ? (
          <p className="text-xs font-medium text-bad-fg" role="alert" data-testid="try-header-error">
            {t("endpoints.try.invalid.header")}
          </p>
        ) : null}
        <div className="w-48">
          <SelectField
            label={t("endpoints.try.bodyKind")}
            value={bodyKind}
            onChange={(event) => setBodyKind(event.target.value as BodyKind)}
            testId="try-body-kind"
          >
            <option value="none">{t("endpoints.try.bodyNone")}</option>
            <option value="json">{t("endpoints.try.bodyJson")}</option>
            <option value="form">{t("endpoints.try.bodyForm")}</option>
          </SelectField>
        </div>
        {bodyKind === "none" ? null : (
          <TextAreaField
            label={t("endpoints.try.body")}
            hint={bodyKind === "json" ? t("endpoints.try.bodyJsonHint") : t("endpoints.try.bodyFormHint")}
            error={
              invalid === "json"
                ? t("endpoints.try.invalid.json")
                : invalid === "form"
                  ? t("endpoints.try.invalid.form")
                  : undefined
            }
            value={bodyText}
            rows={6}
            spellCheck={false}
            className="font-mono text-xs"
            onChange={(event) => setBodyText(event.target.value)}
            testId="try-body"
          />
        )}
        <div>
          <Button type="submit" variant="primary" busy={busy} data-testid="try-run">
            {t("endpoints.try.run")}
          </Button>
        </div>
      </form>
      <ErrorNotice error={error} testId="try-error" />
      {result ? (
        <div className="flex flex-col gap-3" data-testid="try-result">
          <div className="flex items-center gap-2 text-sm">
            <span className="text-muted">{t("endpoints.sampleChanged")}</span>
            <StateBadge state={result.changed ? "review" : "neutral"} testId="try-changed">
              {result.changed ? t("common.yes") : t("common.no")}
            </StateBadge>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <VerdictCard
              title={t("endpoints.try.draft")}
              verdict={result.draft}
              empty={t("endpoints.try.noDraft")}
              testId="try-draft"
            />
            <VerdictCard
              title={t("endpoints.try.published")}
              verdict={result.active}
              empty={t("endpoints.noActive")}
              testId="try-active"
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}
