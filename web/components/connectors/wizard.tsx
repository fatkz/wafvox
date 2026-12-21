"use client";

import { useMemo, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { useApp } from "@/components/app";
import { can } from "@/lib/permissions";
import { roleLabel } from "@/lib/views/team";
import { FIREWALLS } from "@/components/connectors/list";
import {
  ConnectorStateBadge,
  HealthBadge,
  ModeBadge,
  ReportView,
  VersionStatusBadge,
} from "@/components/connectors/parts";
import { useFocusOnChange } from "@/components/hooks";
import { useReauth } from "@/components/reauth";
import { useSession } from "@/components/session";
import {
  Badge,
  Button,
  Card,
  ErrorNotice,
  Fact,
  Facts,
  FieldAction,
  FieldRow,
  LinkButton,
  Notice,
  SelectField,
  TextField,
  cx,
} from "@/components/ui";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import type {
  Connector,
  ConnectorMode,
  ConnectorUpdate,
  Provider,
  SiteChoice,
  TestResult,
} from "@/lib/api/types";
import {
  SCOPE_METHODS,
  SECRET_REF_PREFIX,
  isRefKey,
  isScopePath,
  isSecretLikeKey,
  isSecretLikeValue,
  isSecretRef,
  isSettingKey,
  isSettingValue,
  isSlug,
  slugFromName,
} from "@/lib/api/validate";
import { DesignerPanel } from "@/components/connectors/designer";
import { DiscoveryPanel } from "@/components/connectors/discovery";
import { VersionRollback } from "@/components/connectors/rollback";
import type { Key } from "@/lib/i18n/index";

const STEPS = ["provider", "credential", "settings", "scope", "test", "review", "activate"] as const;
type StepId = (typeof STEPS)[number];

const ENVIRONMENT = /^[a-z0-9][a-z0-9_-]{1,63}$/;

interface Row {
  key: string;
  value: string;
}

interface Draft {
  provider: string;
  name: string;
  slug: string;
  slugEdited: boolean;
  region: string;
  agentGroup: string;
  mode: ConnectorMode;
  values: Record<string, string>;
  refRows: Row[];
  plainRows: Row[];
  environment: string;
  method: string;
  path: string;
}

type Errors = Record<string, string>;

function environmentGuess(site: SiteChoice): string {
  for (const candidate of [site.environment.name.toLowerCase(), site.environment.kind.toLowerCase()]) {
    if (ENVIRONMENT.test(candidate)) {
      return candidate;
    }
  }
  return "";
}

function emptyDraft(site: SiteChoice): Draft {
  return {
    provider: "",
    name: "",
    slug: "",
    slugEdited: false,
    region: "",
    agentGroup: "",
    mode: "dry_run",
    values: {},
    refRows: [],
    plainRows: [],
    environment: environmentGuess(site),
    method: "POST",
    path: "/",
  };
}

function draftFrom(connector: Connector, provider: Provider | undefined): Draft {
  const known = new Set(provider?.config ?? []);
  const rows = Object.entries(connector.settings)
    .filter(([key]) => !known.has(key))
    .map(([key, value]) => ({ key, value }));
  return {
    provider: connector.provider,
    name: connector.name,
    slug: connector.slug,
    slugEdited: true,
    region: connector.region,
    agentGroup: connector.agent_group,
    mode: connector.mode,
    values: Object.fromEntries(Object.entries(connector.settings).filter(([key]) => known.has(key))),
    refRows: rows.filter((row) => isRefKey(row.key)),
    plainRows: rows.filter((row) => !isRefKey(row.key)),
    environment: connector.scope.environment,
    method: connector.scope.method,
    path: connector.scope.path,
  };
}

function settingsOf(draft: Draft, provider: Provider | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of provider?.config ?? []) {
    out[key] = (draft.values[key] ?? "").trim();
  }
  if (provider?.custom) {
    for (const row of [...draft.refRows, ...draft.plainRows]) {
      if (row.key.trim() !== "") {
        out[row.key.trim()] = row.value.trim();
      }
    }
  }
  return out;
}

function bodyOf(
  draft: Draft,
  provider: Provider | undefined,
  host: string,
): Omit<Required<ConnectorUpdate>, "template"> {
  return {
    name: draft.name.trim(),
    region: draft.region.trim(),
    agent_group: draft.agentGroup.trim(),
    mode: draft.mode,
    scope: { environment: draft.environment.trim(), host, method: draft.method, path: draft.path.trim() },
    settings: settingsOf(draft, provider),
  };
}

function Stepper(props: {
  current: number;
  reachable: (index: number) => boolean;
  onSelect: (index: number) => void;
}) {
  const { t } = useApp();
  return (
    <nav aria-label={t("wizard.steps")}>
      <ol className="flex flex-wrap gap-1.5" data-testid="stepper">
        {STEPS.map((id, index) => {
          const current = index === props.current;
          const done = index < props.current;
          return (
            <li key={id}>
              <button
                type="button"
                disabled={!props.reachable(index)}
                aria-current={current ? "step" : undefined}
                onClick={() => props.onSelect(index)}
                className={cx(
                  "flex min-h-9 items-center gap-2 rounded-full border px-3 text-xs font-semibold disabled:cursor-not-allowed",
                  current
                    ? "border-accent bg-accent text-accent-fg"
                    : done
                      ? "border-line-strong bg-accent-soft text-fg"
                      : "border-line-strong bg-surface text-muted",
                )}
                data-testid={`step-${id}`}
                data-state={current ? "current" : done ? "done" : "upcoming"}
              >
                <span aria-hidden="true">{index + 1}</span>
                <span>{t(`wizard.step.${id}`)}</span>
                {done ? <span className="sr-only">{t("wizard.stepDone")}</span> : null}
              </button>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

function Rows(props: {
  rows: Row[];
  onChange: (rows: Row[]) => void;
  errors: Errors;
  prefix: string;
  keyLabel: string;
  valueLabel: string;
  addLabel: string;
  hint: string;
  placeholder?: string;
}) {
  const { t } = useApp();
  return (
    <div className="flex flex-col gap-3">
      {props.rows.map((row, index) => (
        <FieldRow key={index} className="sm:grid-cols-[minmax(0,1fr)_minmax(0,2fr)_auto]">
          <TextField
            label={props.keyLabel}
            value={row.key}
            spellCheck={false}
            autoCapitalize="none"
            error={props.errors[`${props.prefix}.${index}.key`]}
            onChange={(event) =>
              props.onChange(
                props.rows.map((item, at) => (at === index ? { ...item, key: event.target.value } : item)),
              )
            }
            testId={`${props.prefix}-key-${index}`}
          />
          <TextField
            label={props.valueLabel}
            value={row.value}
            spellCheck={false}
            autoCapitalize="none"
            autoComplete="off"
            placeholder={props.placeholder}
            hint={props.hint}
            error={props.errors[`${props.prefix}.${index}.value`]}
            onChange={(event) =>
              props.onChange(
                props.rows.map((item, at) => (at === index ? { ...item, value: event.target.value } : item)),
              )
            }
            testId={`${props.prefix}-value-${index}`}
          />
          <FieldAction>
            <Button onClick={() => props.onChange(props.rows.filter((_, at) => at !== index))}>
              {t("wizard.removeRow", { n: index + 1 })}
            </Button>
          </FieldAction>
        </FieldRow>
      ))}
      <div>
        <Button
          onClick={() => props.onChange([...props.rows, { key: "", value: "" }])}
          data-testid={`${props.prefix}-add`}
        >
          {props.addLabel}
        </Button>
      </div>
    </div>
  );
}

function ChangeRows(props: { connector: Connector }) {
  const { t } = useApp();
  const { connector } = props;
  const next = connector.versions.find((item) => item.version === connector.latest_version);
  const previous =
    connector.active_version === null
      ? undefined
      : connector.versions.find((item) => item.version === connector.active_version);
  const rows = useMemo(() => {
    const out: { label: string; before: string | undefined; after: string | undefined }[] = [];
    const push = (label: string, before: string | undefined, after: string | undefined) =>
      out.push({ label, before, after });
    push(t("connector.mode"), previous?.mode, next?.mode ?? connector.mode);
    const scope = next?.scope ?? connector.scope;
    push(t("scope.environment"), previous?.scope.environment, scope.environment);
    push(t("scope.host"), previous?.scope.host, scope.host);
    push(t("scope.method"), previous?.scope.method, scope.method);
    push(t("scope.path"), previous?.scope.path, scope.path);
    const settings = next?.settings ?? connector.settings;
    for (const key of [
      ...new Set([...Object.keys(previous?.settings ?? {}), ...Object.keys(settings)]),
    ].sort()) {
      push(key, previous?.settings[key], settings[key]);
    }
    return out;
  }, [connector, next, previous, t]);
  return (
    <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={t("review.changes")}>
      <table className="w-full min-w-[30rem] border-collapse text-left text-sm" data-testid="change-table">
        <caption className="sr-only">{t("review.changes")}</caption>
        <thead>
          <tr className="border-b border-line text-xs text-muted">
            <th scope="col" className="py-2 pr-3 font-medium">
              {t("review.field")}
            </th>
            <th scope="col" className="py-2 pr-3 font-medium">
              {previous ? t("review.before", { n: previous.version }) : t("review.beforeNone")}
            </th>
            <th scope="col" className="py-2 pr-3 font-medium">
              {t("review.after", { n: connector.latest_version })}
            </th>
            <th scope="col" className="py-2 font-medium">
              {t("review.change")}
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const kind =
              row.before === undefined
                ? "added"
                : row.after === undefined
                  ? "removed"
                  : row.before === row.after
                    ? "same"
                    : "changed";
            return (
              <tr key={row.label} className="border-b border-line align-top" data-change={kind}>
                <th scope="row" className="py-2 pr-3 font-medium text-fg">
                  {row.label}
                </th>
                <td className="py-2 pr-3 font-mono text-xs break-all text-muted">
                  {row.before ?? t("common.none")}
                </td>
                <td className="py-2 pr-3 font-mono text-xs break-all text-fg">
                  {row.after ?? t("common.none")}
                </td>
                <td className="py-2">
                  <Badge tone={kind === "same" ? "neutral" : kind === "removed" ? "warn" : "info"}>
                    {t(`review.kind.${kind}`)}
                  </Badge>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function ConnectorWizard(props: { site: SiteChoice; providers: Provider[]; existing?: Connector }) {
  const { t, label } = useApp();
  const { guard, dialog } = useReauth();
  const { org } = useSession();
  const owner = can(org, "restriction.network_wide");
  const host = props.site.site.hostname;
  const [connector, setConnector] = useState<Connector | null>(props.existing ?? null);
  const [draft, setDraft] = useState<Draft>(() =>
    props.existing
      ? draftFrom(
          props.existing,
          props.providers.find((item) => item.id === props.existing?.provider),
        )
      : emptyDraft(props.site),
  );
  const provider = props.providers.find((item) => item.id === draft.provider);
  const [saved, setSaved] = useState<string>(() =>
    props.existing ? JSON.stringify(bodyOf(draft, provider, props.existing.scope.host)) : "",
  );
  const [step, setStep] = useState(props.existing ? 1 : 0);
  const [reached, setReached] = useState(props.existing ? 4 : 0);
  const [errors, setErrors] = useState<Errors>({});
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const [conflict, setConflict] = useState(false);
  const [reloaded, setReloaded] = useState(false);
  const [test, setTest] = useState<TestResult | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [activated, setActivated] = useState<Connector | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [ackRequired, setAckRequired] = useState(false);
  const heading = useFocusOnChange<HTMLHeadingElement>(step);

  const scopeHost = connector?.scope.host ?? host;
  const body = bodyOf(draft, provider, scopeHost);
  const dirty = connector === null || JSON.stringify(body) !== saved;
  const testCurrent =
    test !== null && connector !== null && !dirty && test.version === connector.latest_version;
  const testPassed = testCurrent && test.status === "tested";
  const latest = connector?.versions.find((item) => item.version === connector.latest_version);
  const networkWide =
    body.mode === "live" &&
    testCurrent &&
    ((latest?.network_wide ?? connector?.network_wide) === true || ackRequired);
  const liveBlocked = body.mode === "live" && testCurrent && !test.report.scope_ok && !networkWide;
  const stepId: StepId = STEPS[step] ?? "provider";
  const refKeys = (provider?.config ?? []).filter(isRefKey);
  const plainKeys = (provider?.config ?? []).filter((key) => !isRefKey(key));
  const isCustomTemplate =
    provider?.custom === true && (draft.provider === "custom_rest" || draft.provider === "custom_webhook");
  const isDiscoverable =
    connector !== null && (draft.provider === "cloudflare" || draft.provider === "aws_waf");

  function patch(change: Partial<Draft>) {
    setDraft((previous) => ({ ...previous, ...change }));
  }

  function reachable(index: number): boolean {
    if (activated !== null) {
      return index === STEPS.length - 1;
    }
    if (index > reached) {
      return false;
    }
    if (index > 4 && !testPassed) {
      return false;
    }
    if (index > 5 && (!confirmed || liveBlocked)) {
      return false;
    }
    return true;
  }

  function validate(id: StepId): Errors {
    const found: Errors = {};
    const need = (field: string, ok: boolean, message: Key) => {
      if (!ok) {
        found[field] = t(message);
      }
    };
    if (id === "provider") {
      need("provider", provider !== undefined, "wizard.error.provider");
    }
    if (id === "credential") {
      for (const key of refKeys) {
        need(`value.${key}`, isSecretRef((draft.values[key] ?? "").trim()), "wizard.error.ref");
      }
      draft.refRows.forEach((row, index) => {
        need(
          `refRows.${index}.key`,
          isSettingKey(row.key.trim()) && isRefKey(row.key.trim()),
          "wizard.error.refKey",
        );
        need(`refRows.${index}.value`, isSecretRef(row.value.trim()), "wizard.error.ref");
      });
    }
    if (id === "settings") {
      need("name", draft.name.trim().length >= 1 && draft.name.trim().length <= 120, "wizard.error.name");
      need("slug", isSlug(draft.slug), "wizard.error.slug");
      need("region", draft.region.trim().length <= 64, "wizard.error.short");
      need("agentGroup", draft.agentGroup.trim().length <= 64, "wizard.error.short");
      for (const key of plainKeys) {
        const value = (draft.values[key] ?? "").trim();
        need(`value.${key}`, isSettingValue(value), "wizard.error.setting");
        need(`value.${key}`, !isSecretLikeValue(value), "wizard.error.secretValue");
      }
      draft.plainRows.forEach((row, index) => {
        const key = row.key.trim();
        if (!isSettingKey(key) || isRefKey(key)) {
          found[`plainRows.${index}.key`] = t("wizard.error.settingKey");
        } else if (isSecretLikeKey(key)) {
          found[`plainRows.${index}.key`] = t("wizard.error.secretKey");
        }
        need(`plainRows.${index}.value`, isSettingValue(row.value.trim()), "wizard.error.setting");
        need(`plainRows.${index}.value`, !isSecretLikeValue(row.value), "wizard.error.secretValue");
      });
    }
    if (id === "scope") {
      need("environment", ENVIRONMENT.test(draft.environment.trim()), "wizard.error.environment");
      need("path", isScopePath(draft.path.trim()), "wizard.error.path");
    }
    return found;
  }

  function go(index: number) {
    setFailure(undefined);
    setErrors({});
    setStep(index);
    setReached((previous) => Math.max(previous, index));
  }

  function next(event: FormEvent) {
    event.preventDefault();
    const found = validate(stepId);
    setErrors(found);
    if (Object.keys(found).length > 0) {
      return;
    }
    if (stepId === "test" && !testPassed) {
      return;
    }
    if (stepId === "review" && (!confirmed || liveBlocked)) {
      return;
    }
    go(step + 1);
  }

  async function saveAndTest() {
    setBusy(true);
    setFailure(undefined);
    setConflict(false);
    setReloaded(false);
    try {
      let current = connector;
      const snapshot = JSON.stringify(body);
      if (current === null) {
        current = await api.connectors.create({
          site_id: props.site.site.id,
          slug: draft.slug,
          provider: draft.provider,
          name: body.name,
          ...(body.region === "" ? {} : { region: body.region }),
          ...(body.agent_group === "" ? {} : { agent_group: body.agent_group }),
          mode: body.mode,
          scope: body.scope,
          settings: body.settings,
        });
      } else if (snapshot !== saved) {
        current = await api.connectors.update(current.id, current.latest_version, body);
      }
      setConnector(current);
      setSaved(snapshot);
      setConfirmed(false);
      setAcknowledged(false);
      setAckRequired(false);
      const result = await api.connectors.test(current.id, current.latest_version);
      setTest(result);
      setConnector(await api.connectors.get(current.id));
    } catch (error) {
      if (isApiError(error, "VERSION_MISMATCH")) {
        setConflict(true);
      } else {
        setFailure(error);
      }
    } finally {
      setBusy(false);
    }
  }

  async function reload() {
    if (connector === null) {
      return;
    }
    setBusy(true);
    setFailure(undefined);
    try {
      const fresh = await api.connectors.get(connector.id);
      const freshDraft = draftFrom(
        fresh,
        props.providers.find((item) => item.id === fresh.provider),
      );
      setConnector(fresh);
      setDraft(freshDraft);
      setSaved(
        JSON.stringify(
          bodyOf(
            freshDraft,
            props.providers.find((item) => item.id === fresh.provider),
            fresh.scope.host,
          ),
        ),
      );
      setTest(null);
      setConfirmed(false);
      setAcknowledged(false);
      setAckRequired(false);
      setConflict(false);
      setReloaded(true);
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  async function activate() {
    if (connector === null) {
      return;
    }
    setBusy(true);
    setFailure(undefined);
    try {
      const result = await guard(() =>
        api.connectors.activate(connector.id, connector.latest_version, networkWide && acknowledged),
      );
      setActivated(result);
      setConnector(result);
    } catch (error) {
      if (isApiError(error, "VERSION_MISMATCH")) {
        setConflict(true);
      } else {
        if (isApiError(error, "NETWORK_WIDE_ACK_REQUIRED")) {
          setAckRequired(true);
        }
        setFailure(error);
      }
    } finally {
      setBusy(false);
    }
  }

  const wideWarning = networkWide ? (
    <Notice tone="bad" title={t("networkWide.connectorTitle")} testId="network-wide-warning">
      {t("networkWide.connectorLead")}
    </Notice>
  ) : null;

  function footer(nextLabel: string, nextDisabled = false, extra?: ReactNode) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-4">
        <Button onClick={() => go(step - 1)} disabled={step === 0 || busy} data-testid="wizard-back">
          {t("wizard.back")}
        </Button>
        <div className="flex flex-wrap gap-2">
          {extra}
          <Button type="submit" variant="primary" disabled={nextDisabled || busy} data-testid="wizard-next">
            {nextLabel}
          </Button>
        </div>
      </div>
    );
  }

  const refHint = (
    <>
      {t("wizard.refHint")} <code className="font-mono">{SECRET_REF_PREFIX}…</code>
    </>
  );

  let content: ReactNode = null;
  if (stepId === "provider") {
    content = (
      <form onSubmit={next} noValidate className="flex flex-col gap-4">
        {connector !== null ? <Notice tone="info">{t("wizard.providerLocked")}</Notice> : null}
        <fieldset className="flex flex-col gap-3" disabled={connector !== null}>
          <legend className="mb-2 text-sm font-medium text-fg">{t("wizard.providerLegend")}</legend>
          {props.providers.map((item) => (
            <label
              key={item.id}
              className="flex cursor-pointer gap-3 rounded-lg border border-line-strong bg-surface p-4 has-[:checked]:border-accent has-[:checked]:bg-accent-soft"
              data-testid="provider-option"
              data-provider={item.id}
            >
              <input
                type="radio"
                name="provider"
                value={item.id}
                checked={draft.provider === item.id}
                onChange={() => patch({ provider: item.id, values: {}, refRows: [], plainRows: [] })}
                className="mt-1 size-4 accent-accent"
                aria-labelledby={`provider-${item.id}-name provider-${item.id}-id`}
                aria-describedby={`provider-${item.id}-facts`}
                data-testid={`provider-${item.id}`}
              />
              <span className="flex min-w-0 flex-1 flex-col gap-2">
                <span className="flex flex-wrap items-center gap-2">
                  <span id={`provider-${item.id}-name`} className="text-sm font-semibold text-fg">
                    {item.name}
                  </span>
                  <code id={`provider-${item.id}-id`} className="font-mono text-xs text-muted">
                    {item.id}
                  </code>
                  <Badge
                    tone={item.verified_live ? "ok" : "warn"}
                    testId="provider-live"
                    data={{ live: String(item.verified_live) }}
                  >
                    {item.verified_live
                      ? t("provider.liveVerified")
                      : t("provider.liveNotVerified", { mode: item.mode })}
                  </Badge>
                  {item.custom ? <Badge tone="neutral">{t("provider.custom")}</Badge> : null}
                </span>
                <span
                  id={`provider-${item.id}-facts`}
                  className="grid gap-x-4 gap-y-1 text-xs text-muted sm:grid-cols-2"
                >
                  <span>
                    {t("provider.transport")}: <code className="font-mono text-fg">{item.transport}</code>
                  </span>
                  <span>
                    {t("provider.status")}:{" "}
                    <span className="text-fg" data-testid="provider-status">
                      {item.status}
                    </span>
                  </span>
                  <span className="sm:col-span-2">
                    {t("provider.settings")}:{" "}
                    <code className="font-mono break-all text-fg">
                      {item.config.length > 0 ? item.config.join(", ") : t("provider.freeForm")}
                    </code>
                  </span>
                </span>
              </span>
            </label>
          ))}
        </fieldset>
        {errors.provider ? (
          <p role="alert" className="text-sm font-medium text-bad-fg">
            {errors.provider}
          </p>
        ) : null}
        {footer(t("wizard.next"))}
      </form>
    );
  } else if (stepId === "credential") {
    content = (
      <form onSubmit={next} noValidate className="flex flex-col gap-4">
        <Notice tone="info" title={t("wizard.vaultTitle")} testId="vault-note">
          {t("wizard.vaultLead")}
        </Notice>
        {refKeys.map((key) => (
          <TextField
            key={key}
            label={key}
            type="text"
            value={draft.values[key] ?? ""}
            placeholder={`${SECRET_REF_PREFIX}${key.replace(/_ref$/, "")}`}
            spellCheck={false}
            autoCapitalize="none"
            autoComplete="off"
            hint={refHint}
            error={errors[`value.${key}`]}
            onChange={(event) => patch({ values: { ...draft.values, [key]: event.target.value } })}
            testId={`ref-${key}`}
          />
        ))}
        {provider?.custom ? (
          <Rows
            rows={draft.refRows}
            onChange={(rows) => patch({ refRows: rows })}
            errors={errors}
            prefix="refRows"
            keyLabel={t("wizard.refKey")}
            valueLabel={t("wizard.refValue")}
            addLabel={t("wizard.addRef")}
            hint={t("wizard.refHint")}
            placeholder={`${SECRET_REF_PREFIX}…`}
          />
        ) : null}
        {refKeys.length === 0 && !provider?.custom ? (
          <Notice tone="neutral">{t("wizard.noRefs")}</Notice>
        ) : null}
        {footer(t("wizard.next"))}
      </form>
    );
  } else if (stepId === "settings") {
    content = (
      <form onSubmit={next} noValidate className="flex flex-col gap-4">
        <FieldRow gap="wide" className="sm:grid-cols-2">
          <TextField
            label={t("connector.name")}
            value={draft.name}
            maxLength={120}
            error={errors.name}
            onChange={(event) =>
              patch({
                name: event.target.value,
                ...(draft.slugEdited || connector !== null ? {} : { slug: slugFromName(event.target.value) }),
              })
            }
            testId="connector-name"
          />
          <TextField
            label={t("connector.slug")}
            value={draft.slug}
            readOnly={connector !== null}
            spellCheck={false}
            autoCapitalize="none"
            hint={connector !== null ? t("wizard.slugLocked") : t("wizard.slugHint")}
            error={errors.slug}
            onChange={(event) => patch({ slug: event.target.value, slugEdited: true })}
            testId="connector-slug"
          />
          <TextField
            label={t("connector.region")}
            optional
            value={draft.region}
            maxLength={64}
            error={errors.region}
            onChange={(event) => patch({ region: event.target.value })}
            testId="connector-region"
          />
          <TextField
            label={t("connector.agentGroup")}
            optional
            value={draft.agentGroup}
            maxLength={64}
            error={errors.agentGroup}
            onChange={(event) => patch({ agentGroup: event.target.value })}
            testId="connector-agent-group"
          />
        </FieldRow>
        <fieldset className="flex flex-col gap-3">
          <legend className="mb-2 text-sm font-medium text-fg">{t("wizard.resourceLegend")}</legend>
          <FieldRow gap="wide" className="sm:grid-cols-2">
            {plainKeys.map((key) => (
              <TextField
                key={key}
                label={key}
                value={draft.values[key] ?? ""}
                spellCheck={false}
                autoCapitalize="none"
                autoComplete="off"
                maxLength={512}
                error={errors[`value.${key}`]}
                onChange={(event) => patch({ values: { ...draft.values, [key]: event.target.value } })}
                testId={`setting-${key}`}
              />
            ))}
          </FieldRow>
          {provider?.custom ? (
            <>
              <Notice tone="neutral">{t("wizard.customNote")}</Notice>
              <Rows
                rows={draft.plainRows}
                onChange={(rows) => patch({ plainRows: rows })}
                errors={errors}
                prefix="plainRows"
                keyLabel={t("wizard.settingKey")}
                valueLabel={t("wizard.settingValue")}
                addLabel={t("wizard.addSetting")}
                hint={t("wizard.settingHint")}
              />
            </>
          ) : null}
        </fieldset>
        {isDiscoverable && connector !== null ? (
          <fieldset className="flex flex-col gap-3">
            <legend className="mb-2 text-sm font-medium text-fg">{t("discovery.title")}</legend>
            <DiscoveryPanel
              connectorId={connector.id}
              onPick={(settings) => {
                patch({ values: { ...draft.values, ...settings } });
              }}
            />
          </fieldset>
        ) : null}
        {isCustomTemplate ? (
          <fieldset className="flex flex-col gap-3">
            <legend className="mb-2 text-sm font-medium text-fg">{t("designer.title")}</legend>
            <DesignerPanel provider={draft.provider} template={connector?.versions[0]?.template ?? null} />
          </fieldset>
        ) : null}
        {connector !== null && connector.versions.length > 1 ? (
          <VersionRollback
            connector={connector}
            provider={provider}
            onRollback={(restored) => {
              setConnector(restored);
              const restoredDraft = draftFrom(
                restored,
                props.providers.find((item) => item.id === restored.provider),
              );
              setDraft(restoredDraft);
              setSaved(
                JSON.stringify(
                  bodyOf(
                    restoredDraft,
                    props.providers.find((item) => item.id === restored.provider),
                    restored.scope.host,
                  ),
                ),
              );
              setTest(null);
              setConfirmed(false);
            }}
          />
        ) : null}
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-2 text-sm font-medium text-fg">{t("connector.mode")}</legend>
          {(["dry_run", "live"] as const).map((mode) => (
            <label key={mode} className="flex cursor-pointer items-start gap-3 text-sm text-fg">
              <input
                type="radio"
                name="mode"
                value={mode}
                checked={draft.mode === mode}
                onChange={() => patch({ mode })}
                className="mt-0.5 size-4 accent-accent"
                data-testid={`mode-${mode}`}
              />
              <span>
                <span className="font-medium">{t(`mode.${mode}`)}</span>
                <span className="block text-xs text-muted">{t(`wizard.modeHint.${mode}`)}</span>
              </span>
            </label>
          ))}
        </fieldset>
        {footer(t("wizard.next"))}
      </form>
    );
  } else if (stepId === "scope") {
    content = (
      <form onSubmit={next} noValidate className="flex flex-col gap-4">
        <p className="text-sm text-muted">{t("wizard.scopeLead")}</p>
        <FieldRow gap="wide" className="sm:grid-cols-2">
          <TextField
            label={t("scope.environment")}
            value={draft.environment}
            spellCheck={false}
            autoCapitalize="none"
            hint={t("wizard.environmentHint")}
            error={errors.environment}
            onChange={(event) => patch({ environment: event.target.value })}
            testId="scope-environment"
          />
          <TextField
            label={t("scope.host")}
            value={scopeHost}
            readOnly
            hint={t("wizard.hostHint")}
            testId="scope-host"
          />
          <SelectField
            label={t("scope.method")}
            value={draft.method}
            onChange={(event) => patch({ method: event.target.value })}
            testId="scope-method"
          >
            {SCOPE_METHODS.map((method) => (
              <option key={method} value={method}>
                {method}
              </option>
            ))}
          </SelectField>
          <TextField
            label={t("scope.path")}
            value={draft.path}
            spellCheck={false}
            autoCapitalize="none"
            hint={t("wizard.pathHint")}
            error={errors.path}
            onChange={(event) => patch({ path: event.target.value })}
            testId="scope-path"
          />
        </FieldRow>
        {footer(t("wizard.next"))}
      </form>
    );
  } else if (stepId === "test") {
    content = (
      <form onSubmit={next} noValidate className="flex flex-col gap-4">
        <p className="text-sm text-muted">{t("wizard.testLead")}</p>
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="primary" busy={busy} onClick={() => void saveAndTest()} data-testid="run-test">
            {connector === null
              ? t("wizard.saveAndTest")
              : dirty
                ? t("wizard.saveVersionAndTest")
                : t("wizard.testAgain")}
          </Button>
          {connector !== null ? (
            <span className="text-sm text-muted" data-testid="draft-version">
              {dirty
                ? t("wizard.unsaved", { n: connector.latest_version + 1 })
                : t("wizard.savedVersion", { n: connector.latest_version })}
            </span>
          ) : null}
        </div>
        {busy ? (
          <p role="status" className="text-sm text-muted">
            {t("wizard.testing")}
          </p>
        ) : null}
        {testCurrent ? (
          <Card labelledBy="test-result-title">
            <div className="mb-4 flex flex-wrap items-center gap-2">
              <h3 id="test-result-title" className="text-sm font-semibold text-fg">
                {t("wizard.testResult", { n: test.version })}
              </h3>
              <VersionStatusBadge status={test.status} />
              <HealthBadge health={test.health} />
            </div>
            <ReportView report={test.report} />
          </Card>
        ) : null}
        {testCurrent && !testPassed ? (
          <Notice tone="bad" live="alert" testId="test-blocked">
            {t("wizard.testBlocked")}
          </Notice>
        ) : null}
        {footer(t("wizard.next"), !testPassed)}
      </form>
    );
  } else if (stepId === "review" && connector !== null) {
    content = (
      <form onSubmit={next} noValidate className="flex flex-col gap-4">
        <p className="text-sm text-muted">{t("review.lead")}</p>
        <Facts>
          <Fact label={t("connector.name")}>{connector.name}</Fact>
          <Fact label={t("connector.provider")}>
            <code className="font-mono text-xs">{connector.provider}</code>
          </Fact>
          <Fact label={t("review.version")} testId="review-version">
            {connector.latest_version}
          </Fact>
          <Fact label={t("review.activeVersion")}>{connector.active_version ?? t("common.none")}</Fact>
          <Fact label={t("connector.mode")}>
            <ModeBadge mode={connector.mode} />
          </Fact>
        </Facts>
        <ChangeRows connector={connector} />
        <Notice tone={connector.mode === "live" ? "warn" : "info"} testId="review-effect">
          {connector.mode === "live" ? t("review.effect.live") : t("review.effect.dry_run")}{" "}
          {connector.active_version !== null
            ? t("review.supersede", { n: connector.active_version })
            : t("review.firstActivation")}
        </Notice>
        {wideWarning}
        {liveBlocked ? (
          <Notice tone="bad" live="alert" testId="review-live-blocked">
            {t("review.liveBlocked")}
          </Notice>
        ) : null}
        <label className="flex cursor-pointer items-start gap-3 text-sm text-fg">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(event) => setConfirmed(event.target.checked)}
            className="mt-0.5 size-4 accent-accent"
            data-testid="review-confirm"
          />
          <span>{t("review.confirm", { n: connector.latest_version })}</span>
        </label>
        {footer(t("review.continue"), !confirmed || liveBlocked)}
      </form>
    );
  } else if (stepId === "activate" && connector !== null) {
    content = (
      <div className="flex flex-col gap-4">
        {activated === null ? (
          <>
            <p className="text-sm text-muted">{t("activate.lead", { n: connector.latest_version })}</p>
            {wideWarning}
            {networkWide && !owner ? (
              <Notice tone="warn" testId="network-wide-owner-only">
                {t("networkWide.ownerOnly", { role: roleLabel(label, org ?? { role: "" }) })}
              </Notice>
            ) : null}
            {networkWide ? (
              <label className="flex cursor-pointer items-start gap-3 text-sm text-fg">
                <input
                  type="checkbox"
                  checked={acknowledged}
                  disabled={!owner}
                  onChange={(event) => setAcknowledged(event.target.checked)}
                  className="mt-0.5 size-4 accent-accent"
                  data-testid="network-wide-ack"
                />
                <span>{t("networkWide.connectorAck", { n: connector.latest_version })}</span>
              </label>
            ) : null}
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-4">
              <Button onClick={() => go(step - 1)} disabled={busy} data-testid="wizard-back">
                {t("wizard.back")}
              </Button>
              <Button
                variant="primary"
                busy={busy}
                disabled={networkWide && (!acknowledged || !owner)}
                onClick={() => void activate()}
                data-testid="activate"
              >
                {t("activate.submit", { n: connector.latest_version })}
              </Button>
            </div>
          </>
        ) : (
          <>
            <Notice tone="ok" live="status" title={t("activate.doneTitle")} testId="activate-done">
              {t("activate.doneLead", { n: activated.active_version ?? activated.latest_version })}
            </Notice>
            <Facts>
              <Fact label={t("connector.state")}>
                <ConnectorStateBadge state={activated.state} />
              </Fact>
              <Fact label={t("review.activeVersion")} testId="activated-version">
                {activated.active_version ?? t("common.none")}
              </Fact>
              <Fact label={t("connector.mode")}>
                <ModeBadge mode={activated.active_mode ?? activated.mode} />
              </Fact>
            </Facts>
            <div>
              <LinkButton href={FIREWALLS} variant="primary" testId="wizard-finish">
                {t("activate.back")}
              </LinkButton>
            </div>
          </>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-5" data-testid="wizard" data-step={stepId}>
      <Stepper current={step} reachable={reachable} onSelect={go} />
      <Card>
        <div className="flex flex-col gap-4">
          <h2 ref={heading} tabIndex={-1} className="text-lg font-semibold text-fg" data-testid="step-title">
            {t("wizard.stepTitle", { n: step + 1, total: STEPS.length, name: t(`wizard.step.${stepId}`) })}
          </h2>
          {conflict ? (
            <Notice tone="warn" live="alert" title={t("wizard.conflictTitle")} testId="version-conflict">
              <p>{t("wizard.conflictLead")}</p>
              <div className="mt-2">
                <Button busy={busy} onClick={() => void reload()} data-testid="conflict-reload">
                  {t("wizard.reload")}
                </Button>
              </div>
            </Notice>
          ) : null}
          {reloaded ? (
            <Notice tone="info" live="status" testId="reloaded">
              {t("wizard.reloaded")}
            </Notice>
          ) : null}
          <ErrorNotice error={failure} testId="wizard-error" />
          {content}
        </div>
      </Card>
      {dialog}
    </div>
  );
}
