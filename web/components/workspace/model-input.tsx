"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { StateBadge, Switch } from "@/components/kit";
import { useToast } from "@/components/toast";
import { Button, CodeBlock, ErrorNotice, FieldAction, FieldRow, Notice, TextField } from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { PolicyDraft, PolicyParam, PolicyRoute } from "@/lib/api/types";
import { canaryDigest, createCanary } from "@/lib/canary";
import { MAX_CANARIES, PROMPT_INJECTION_CLASS } from "@/lib/catalogue";
import type { Key } from "@/lib/i18n/index";
import { PURPOSE_LIMIT, offerReview, reviewFields } from "@/lib/views/model-review";
import type { PurposeProblem, ReviewField, ReviewReason } from "@/lib/views/model-review";

type Location = "path_params" | "query" | "headers" | "body";

interface TextParam {
  key: string;
  location: Location;
  index: number;
  param: PolicyParam;
}

const REASONS: Record<ReviewReason, Key> = {
  header: "modelInput.reasonHeader",
  type: "modelInput.reasonType",
  multi: "modelInput.reasonMulti",
  name: "modelInput.reasonName",
  method: "modelInput.reasonMethod",
};

const PROBLEMS: Record<PurposeProblem, Key> = {
  empty: "modelInput.purposeEmpty",
  invalid: "modelInput.purposeInvalid",
};

const PREFIX: Record<Location, string> = {
  path_params: "path",
  query: "query",
  headers: "header",
  body: "body",
};

function textFields(route: PolicyRoute): TextParam[] {
  const from = (location: Location, params: PolicyParam[] | null | undefined) =>
    (params ?? []).flatMap((param, index) =>
      param.type === "string" ? [{ key: `${PREFIX[location]}.${param.name}`, location, index, param }] : [],
    );
  return [
    ...from("path_params", route.path_params),
    ...from("query", route.query),
    ...from("headers", route.headers),
    ...from("body", route.body?.fields),
  ];
}

function withClass(route: PolicyRoute, field: TextParam, on: boolean): PolicyRoute {
  const update = (params: PolicyParam[] | null | undefined) =>
    (params ?? []).map((param, index) => {
      if (index !== field.index) return param;
      const rest = (param.deny ?? []).filter((item) => item !== PROMPT_INJECTION_CLASS);
      const deny = on ? [...rest, PROMPT_INJECTION_CLASS] : rest;
      return { ...param, deny: deny.length > 0 ? deny : undefined };
    });
  switch (field.location) {
    case "path_params":
      return { ...route, path_params: update(route.path_params) };
    case "query":
      return { ...route, query: update(route.query) };
    case "headers":
      return { ...route, headers: update(route.headers) };
    case "body":
      return route.body ? { ...route, body: { ...route.body, fields: update(route.body.fields) } } : route;
  }
}

export function ModelInputFields(props: {
  site: string;
  draft: PolicyDraft;
  route: PolicyRoute;
  editable: boolean;
  onChanged: () => void;
}) {
  const { t } = useApp();
  const toast = useToast();
  const { route } = props;
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const [token, setToken] = useState("");
  const [purposes, setPurposes] = useState<Record<string, string>>({});
  const [problems, setProblems] = useState<Record<string, PurposeProblem>>({});
  const fields = textFields(route);
  const reviewed = reviewFields(route);
  const response = route.response;
  const digests = response?.canary_digests ?? [];
  const inspected = (response?.fields ?? []).length > 0;

  async function save(name: string, next: PolicyRoute, message: string) {
    setBusy(name);
    setError(undefined);
    try {
      await api.policy.putRoute(props.site, props.draft.revision, next);
      toast("ok", message);
      props.onChanged();
      return true;
    } catch (failure) {
      setError(failure);
      return false;
    } finally {
      setBusy("");
    }
  }

  async function addCanary() {
    if (!response) return;
    const created = createCanary();
    const digest = await canaryDigest(created);
    const saved = await save(
      "canary",
      { ...route, response: { ...response, canary_digests: [...digests, digest] } },
      t("modelInput.canarySaved"),
    );
    if (saved) setToken(created);
  }

  function setPurpose(key: string, value: string | null) {
    setPurposes((current) => {
      const next = { ...current };
      if (value === null) delete next[key];
      else next[key] = value;
      return next;
    });
  }

  function setProblem(key: string, problem: PurposeProblem | null) {
    setProblems((current) => {
      const next = { ...current };
      if (problem === null) delete next[key];
      else next[key] = problem;
      return next;
    });
  }

  async function review(field: ReviewField, purpose: string | null) {
    const result = offerReview(route, field, purpose);
    if ("problem" in result) {
      setProblem(field.key, result.problem);
      return;
    }
    setProblem(field.key, null);
    if (await save(field.key, result.route, t("modelInput.saved"))) {
      setPurpose(field.key, purpose === null ? null : purpose.trim());
    }
  }

  function toggleReview(field: ReviewField, on: boolean) {
    if (on) {
      setPurpose(field.key, field.param.purpose ?? "");
    } else if (field.param.review) {
      void review(field, null);
    } else {
      setPurpose(field.key, null);
      setProblem(field.key, null);
    }
  }

  function reviewRow(field: ReviewField) {
    const testId = `model-review-${field.key}`;
    const offered = field.param.review === true;
    const state = (
      <StateBadge state={offered ? "allow" : "neutral"} testId={`${testId}-state`}>
        {offered ? t("modelInput.offered") : t("modelInput.notOffered")}
      </StateBadge>
    );
    if (field.reason) {
      return (
        <div key={field.key} className="flex flex-wrap items-baseline gap-x-2 text-sm" data-testid={testId}>
          <code className="text-xs break-all">{field.key}</code>
          <span className="text-muted" data-testid={`${testId}-reason`}>
            {t(REASONS[field.reason], { method: route.method })}
          </span>
        </div>
      );
    }
    if (!props.editable) {
      return (
        <div key={field.key} className="flex flex-col gap-1 text-sm" data-testid={testId}>
          <div className="flex flex-wrap items-center gap-2">
            <code className="text-xs break-all">{field.key}</code>
            {state}
          </div>
          {offered && field.param.purpose ? <p className="text-muted">{field.param.purpose}</p> : null}
        </div>
      );
    }
    const draft = purposes[field.key];
    const open = offered || draft !== undefined;
    const problem = problems[field.key];
    return (
      <div key={field.key} className="flex flex-col gap-1" data-testid={testId}>
        <div className="flex flex-wrap items-center gap-2">
          <Switch
            checked={open}
            disabled={busy !== ""}
            label={t("modelInput.reviewField", { field: field.key })}
            onChange={(on) => toggleReview(field, on)}
            testId={`${testId}-switch`}
          />
          {state}
        </div>
        {open ? (
          <FieldRow>
            <TextField
              label={t("modelInput.purpose")}
              hint={t("modelInput.purposeHint")}
              value={draft ?? field.param.purpose ?? ""}
              maxLength={PURPOSE_LIMIT}
              error={problem ? t(PROBLEMS[problem]) : undefined}
              onChange={(event) => {
                setPurpose(field.key, event.target.value);
                setProblem(field.key, null);
              }}
              testId={`${testId}-purpose`}
            />
            <FieldAction>
              <Button
                busy={busy === field.key}
                disabled={busy !== ""}
                onClick={() => void review(field, draft ?? field.param.purpose ?? "")}
                data-testid={`${testId}-save`}
              >
                {t("common.save")}
              </Button>
            </FieldAction>
          </FieldRow>
        ) : null}
      </div>
    );
  }

  return (
    <section className="flex flex-col gap-3 rounded-lg border border-line p-3" data-testid="model-input">
      <div className="flex flex-col gap-1">
        <h3 className="text-sm font-semibold text-fg">{t("modelInput.title")}</h3>
        {fields.some((field) => (field.param.deny ?? []).includes(PROMPT_INJECTION_CLASS)) ? (
          <p className="text-xs text-muted">{t("modelInput.lead")}</p>
        ) : null}
      </div>
      <ErrorNotice error={error} testId="model-input-error" />
      {fields.length === 0 ? (
        <p className="text-sm text-muted">{t("modelInput.none")}</p>
      ) : (
        <div className="flex flex-col gap-1">
          {fields.map((field) => (
            <Switch
              key={field.key}
              checked={(field.param.deny ?? []).includes(PROMPT_INJECTION_CLASS)}
              disabled={!props.editable || busy !== ""}
              label={t("modelInput.field", { field: field.key })}
              onChange={(on) => void save(field.key, withClass(route, field, on), t("modelInput.saved"))}
              testId={`model-input-${field.key}`}
            />
          ))}
        </div>
      )}
      {reviewed.length > 0 ? (
        <div className="flex flex-col gap-2 border-t border-line pt-3" data-testid="model-review">
          <div className="flex flex-col gap-1">
            <h4 className="text-sm font-semibold text-fg">{t("modelInput.reviewTitle")}</h4>
            <p className="text-xs text-muted">{t("modelInput.reviewLead")}</p>
            {props.editable ? <p className="text-xs text-muted">{t("modelInput.reviewHint")}</p> : null}
          </div>
          <div className="flex flex-col gap-2">{reviewed.map(reviewRow)}</div>
        </div>
      ) : null}
      <div className="flex flex-col gap-2 border-t border-line pt-3">
        <h4 className="text-sm font-semibold text-fg">{t("modelInput.canaryTitle")}</h4>
        {digests.length > 0 || token ? (
          <p className="text-xs text-muted">{t("modelInput.canaryLead")}</p>
        ) : null}
        {inspected && response ? (
          <>
            <p className="text-sm" data-testid="model-input-canaries">
              {t("modelInput.canaryCount", { n: digests.length })}
            </p>
            {props.editable ? (
              <div>
                <Button
                  busy={busy === "canary"}
                  disabled={busy !== "" || digests.length >= MAX_CANARIES}
                  onClick={() => void addCanary()}
                  data-testid="model-input-canary-add"
                >
                  {t("modelInput.canaryAdd")}
                </Button>
              </div>
            ) : null}
            {token ? (
              <div className="flex flex-col gap-2" data-testid="model-input-canary-token">
                <Notice tone="warn">{t("modelInput.canaryOnce")}</Notice>
                <CodeBlock label={t("modelInput.canaryTitle")}>{token}</CodeBlock>
              </div>
            ) : null}
            <Switch
              checked={response.secrets === true}
              disabled={!props.editable || busy !== ""}
              label={t("modelInput.secrets")}
              onChange={(on) =>
                void save(
                  "secrets",
                  { ...route, response: { ...response, secrets: on || undefined } },
                  t("modelInput.saved"),
                )
              }
              testId="model-input-secrets"
            />
          </>
        ) : (
          <p className="text-sm text-muted">{t("modelInput.canaryNeedsResponse")}</p>
        )}
      </div>
    </section>
  );
}
