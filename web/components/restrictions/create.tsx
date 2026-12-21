"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { can } from "@/lib/permissions";
import { roleLabel } from "@/lib/views/team";
import { ModeBadge, NetworkWideBadge } from "@/components/connectors/parts";
import { useFocusOnChange, useLoad } from "@/components/hooks";
import { useReauth } from "@/components/reauth";
import { RESTRICTIONS, StepList } from "@/components/restrictions/parts";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import {
  Badge,
  Button,
  Card,
  ErrorNotice,
  Fact,
  Facts,
  FieldRow,
  IssueList,
  Loading,
  Notice,
  PageHeader,
  SelectField,
  TextAreaField,
  TextField,
  TextLink,
} from "@/components/ui";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import type { Preview, SiteChoice } from "@/lib/api/types";
import { parseSource } from "@/lib/views/restriction-source";
import {
  REASON_MAX,
  REASON_MIN,
  SCOPE_METHODS,
  TTL_MAX,
  TTL_MIN,
  addressProblem,
  isReason,
  isRouteId,
  isScopePath,
  isTtl,
} from "@/lib/api/validate";

const ENVIRONMENT = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const STALE_CODES = [
  "PREVIEW_EXPIRED",
  "PREVIEW_USED",
  "PREVIEW_STALE",
  "PREVIEW_UNKNOWN",
  "APPROVAL_REJECTED",
];

interface Form {
  address: string;
  routeId: string;
  environment: string;
  method: string;
  path: string;
  minutes: string;
  reason: string;
  connectors: string[];
}

function guess(site: SiteChoice): string {
  for (const candidate of [site.environment.name.toLowerCase(), site.environment.kind.toLowerCase()]) {
    if (ENVIRONMENT.test(candidate)) {
      return candidate;
    }
  }
  return "";
}

function RestrictionFlow(props: {
  site: SiteChoice;
  eventId?: string;
  eventAddress?: string;
  eventRoute?: string;
}) {
  const { t, time, duration, label } = useApp();
  const { guard, dialog } = useReauth();
  const { org } = useSession();
  const owner = can(org, "restriction.network_wide");
  const [confirmedWide, setConfirmedWide] = useState(false);
  const [confirmRequired, setConfirmRequired] = useState(false);
  const router = useRouter();
  const siteId = props.site.site.id;
  const connectors = useLoad(`connectors:${siteId}`, () => api.connectors.list(siteId));
  const [form, setForm] = useState<Form>(() => ({
    address: props.eventAddress ?? "",
    routeId: props.eventRoute ?? "",
    environment: guess(props.site),
    method: "POST",
    path: "/",
    minutes: "10",
    reason: "",
    connectors: [],
  }));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const [preview, setPreview] = useState<Omit<Preview, "approval_token"> | null>(null);
  const token = useRef<string | null>(null);
  const heading = useFocusOnChange<HTMLHeadingElement>(preview === null ? "form" : "preview");

  useEffect(
    () => () => {
      token.current = null;
    },
    [],
  );

  const active = (connectors.data ?? []).filter((item) => item.state === "active");

  function patch(change: Partial<Form>) {
    setForm((previous) => ({ ...previous, ...change }));
  }

  function discard() {
    token.current = null;
    setPreview(null);
    setFailure(undefined);
    setConfirmedWide(false);
    setConfirmRequired(false);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const found: Record<string, string> = {};
    const address = form.address.trim();
    const problem = addressProblem(address);
    if (problem !== null) {
      found.address = t(`restriction.error.address.${problem}`);
    }
    if (!isRouteId(form.routeId.trim())) {
      found.routeId = t("restriction.error.route");
    }
    if (!ENVIRONMENT.test(form.environment.trim())) {
      found.environment = t("wizard.error.environment");
    }
    if (!isScopePath(form.path.trim())) {
      found.path = t("wizard.error.path");
    }
    const ttl = Math.round(Number(form.minutes) * 60);
    if (form.minutes.trim() === "" || !isTtl(ttl)) {
      found.minutes = t("restriction.error.duration", { min: TTL_MIN / 60, max: TTL_MAX / 60 });
    }
    if (!isReason(form.reason)) {
      found.reason = t("common.reasonError", { min: REASON_MIN, max: REASON_MAX });
    }
    setErrors(found);
    if (Object.keys(found).length > 0) {
      return;
    }
    setBusy(true);
    setFailure(undefined);
    try {
      const { approval_token: approval, ...rest } = await api.restrictions.preview({
        site_id: siteId,
        address,
        route_id: form.routeId.trim() || undefined,
        event_id: props.eventId,
        scope: {
          environment: form.environment.trim(),
          host: props.site.site.hostname,
          method: form.method,
          path: form.path.trim(),
        },
        ttl_seconds: ttl,
        reason: form.reason.trim(),
        connector_ids: form.connectors,
      });
      token.current = approval;
      setConfirmedWide(false);
      setConfirmRequired(false);
      setPreview(rest);
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  const wideTargets = (preview?.targets ?? []).filter((target) => target.network_wide === true);
  const wide =
    preview !== null &&
    (preview.network_wide === true ||
      wideTargets.length > 0 ||
      (preview.summary.network_wide ?? 0) > 0 ||
      confirmRequired);

  async function approve() {
    if (preview === null || token.current === null) {
      return;
    }
    const approval = token.current;
    setBusy(true);
    setFailure(undefined);
    try {
      const result = await guard(() =>
        api.restrictions.approve(preview.preview_id, approval, wide && confirmedWide),
      );
      token.current = null;
      router.push(`${RESTRICTIONS}/${result.restriction_id}`);
    } catch (error) {
      if (isApiError(error, "NETWORK_WIDE_CONFIRMATION_REQUIRED")) {
        setConfirmRequired(true);
      }
      setFailure(error);
      setBusy(false);
    }
  }

  if (preview !== null) {
    const targets = preview.targets ?? [];
    const stale = isApiError(failure) && STALE_CODES.includes(failure.code);
    const created = isApiError(failure) ? failure.extras.restriction_id : undefined;
    return (
      <div className="flex flex-col gap-5" data-testid="preview">
        <h2 ref={heading} tabIndex={-1} className="text-lg font-semibold text-fg" data-testid="preview-title">
          {t("preview.title")}
        </h2>
        <Notice tone="info" title={t("preview.changeTitle")} testId="preview-change">
          {targets.length === 0
            ? t("preview.changeLocal", { address: preview.address, duration: duration(preview.ttl_seconds) })
            : t("preview.change", {
                address: preview.address,
                duration: duration(preview.ttl_seconds),
                applicable: preview.summary.applicable,
                total: preview.summary.targets,
                skipped: preview.summary.not_applicable,
              })}
        </Notice>
        <Card>
          <Facts>
            <Fact label={t("restriction.address")} testId="preview-address">
              <code className="font-mono">{preview.address}</code>
            </Fact>
            <Fact label={t("restriction.routeId")}>
              <code className="font-mono text-xs">{preview.route_id}</code>
            </Fact>
            <Fact label={t("restriction.route")}>
              <code className="font-mono text-xs">{`${preview.scope.method} ${preview.scope.host}${preview.scope.path}`}</code>
            </Fact>
            <Fact label={t("scope.environment")}>{preview.scope.environment}</Fact>
            <Fact label={t("restriction.duration")} testId="preview-duration">
              {duration(preview.ttl_seconds)}
            </Fact>
            <Fact label={t("common.reason")}>{preview.reason}</Fact>
            <Fact label={t("preview.validUntil")}>{time(preview.expires_at)}</Fact>
            {preview.event ? (
              <Fact label={t("preview.event")} testId="preview-event">
                <code className="font-mono text-xs">{preview.event.id}</code>
              </Fact>
            ) : null}
          </Facts>
          <ul className="mt-4 flex flex-wrap gap-2" aria-label={t("restriction.summary")}>
            <li>
              <Badge tone="neutral" testId="preview-targets" data={{ count: preview.summary.targets }}>
                {t("preview.targets", { n: preview.summary.targets })}
              </Badge>
            </li>
            <li>
              <Badge tone="ok" testId="preview-applicable" data={{ count: preview.summary.applicable }}>
                {t("preview.applicable", { n: preview.summary.applicable })}
              </Badge>
            </li>
            <li>
              <Badge
                tone={preview.summary.not_applicable > 0 ? "warn" : "neutral"}
                testId="preview-not-applicable"
                data={{ count: preview.summary.not_applicable }}
              >
                {t("preview.notApplicable", { n: preview.summary.not_applicable })}
              </Badge>
            </li>
            {wide ? (
              <li>
                <Badge
                  tone="bad"
                  testId="preview-network-wide"
                  data={{ count: preview.summary.network_wide ?? wideTargets.length }}
                >
                  {t("networkWide.count", { n: preview.summary.network_wide ?? wideTargets.length })}
                </Badge>
              </li>
            ) : null}
          </ul>
        </Card>
        <Card testId="preview-local">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-base font-semibold text-fg">{t("preview.local")}</h3>
            <Badge tone={preview.local.applicable ? "ok" : "warn"}>
              {preview.local.applicable ? t("preview.canApply") : t("preview.cannotApply")}
            </Badge>
          </div>
          <div className="mt-2">
            <IssueList issues={preview.local.issues ?? []} />
          </div>
        </Card>
        {targets.map((target) => (
          <Card
            key={target.connector_id}
            testId="preview-target"
            labelledBy={`preview-target-${target.connector_id}`}
          >
            <div className="flex flex-wrap items-center gap-2" data-applicable={String(target.applicable)}>
              <h3 id={`preview-target-${target.connector_id}`} className="text-base font-semibold text-fg">
                {target.slug}
              </h3>
              <code className="font-mono text-xs text-muted">{target.provider}</code>
              <ModeBadge mode={target.mode} />
              {target.network_wide === true ? <NetworkWideBadge /> : null}
              <Badge tone="neutral">{t("connector.versionN", { n: target.version })}</Badge>
              <Badge
                tone={target.applicable ? "ok" : "warn"}
                testId="target-applicable"
                data={{ applicable: String(target.applicable) }}
              >
                {target.applicable ? t("preview.canApply") : t("preview.cannotApply")}
              </Badge>
            </div>
            <div className="mt-3 flex flex-col gap-4">
              <IssueList issues={target.issues ?? []} testId="target-issues" />
              <StepList
                steps={target.steps ?? []}
                title={t("preview.steps")}
                empty={t("preview.stepsNone")}
                testId="target-steps"
              />
              <StepList
                steps={target.rollback ?? []}
                title={t("preview.rollback")}
                empty={t("preview.rollbackNone")}
                testId="target-rollback"
              />
            </div>
          </Card>
        ))}
        <ErrorNotice error={failure} testId="approve-error">
          {created ? (
            <TextLink href={`${RESTRICTIONS}/${created}`}>{t("preview.openCreated")}</TextLink>
          ) : stale ? (
            t("preview.again")
          ) : null}
        </ErrorNotice>
        {wide ? (
          <div
            className="flex flex-col gap-3 rounded-lg border-2 border-bad-fg bg-surface p-4"
            data-testid="network-wide-confirm"
          >
            <h3 className="text-base font-semibold text-fg">{t("networkWide.restrictionTitle")}</h3>
            <p className="text-sm text-fg">{t("networkWide.restrictionLead")}</p>
            {wideTargets.length > 0 ? (
              <ul
                className="flex flex-col gap-1.5"
                aria-label={t("networkWide.restrictionTargets")}
                data-testid="network-wide-targets"
              >
                {wideTargets.map((target) => (
                  <li key={target.connector_id} className="flex flex-wrap items-center gap-2 text-sm text-fg">
                    <span className="font-semibold">{target.slug}</span>
                    <code className="font-mono text-xs text-muted">{target.provider}</code>
                    <NetworkWideBadge />
                  </li>
                ))}
              </ul>
            ) : null}
            {!owner ? (
              <Notice tone="warn" testId="network-wide-owner-only">
                {t("networkWide.ownerOnly", { role: roleLabel(label, org ?? { role: "" }) })}
              </Notice>
            ) : null}
            <label className="flex cursor-pointer items-start gap-3 text-sm text-fg">
              <input
                type="checkbox"
                checked={confirmedWide}
                disabled={!owner}
                onChange={(event) => setConfirmedWide(event.target.checked)}
                className="mt-0.5 size-4 accent-accent"
                data-testid="network-wide-confirm-check"
              />
              <span>{t("networkWide.restrictionConfirm", { address: preview.address })}</span>
            </label>
          </div>
        ) : null}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button onClick={discard} disabled={busy} data-testid="preview-back">
            {t("preview.back")}
          </Button>
          <Button
            variant="primary"
            busy={busy}
            disabled={stale || created !== undefined || (wide && (!confirmedWide || !owner))}
            onClick={() => void approve()}
            data-testid="approve"
          >
            {t("preview.approve")}
          </Button>
        </div>
        <p className="text-xs text-muted">{t("preview.tokenNote")}</p>
        {dialog}
      </div>
    );
  }

  return (
    <Card>
      <form onSubmit={submit} noValidate className="flex flex-col gap-5" data-testid="restriction-form">
        <h2 ref={heading} tabIndex={-1} className="text-lg font-semibold text-fg">
          {t("restriction.formTitle")}
        </h2>
        <ErrorNotice error={failure} testId="preview-error" />
        <FieldRow gap="wide" className="sm:grid-cols-2">
          <TextField
            label={t("restriction.address")}
            hint={t("restriction.addressHint")}
            value={form.address}
            spellCheck={false}
            autoCapitalize="none"
            autoComplete="off"
            inputMode="text"
            error={errors.address}
            onChange={(event) => patch({ address: event.target.value })}
            testId="restriction-address"
          />
          <TextField
            label={t("restriction.duration")}
            hint={t("restriction.durationHint", { min: TTL_MIN / 60, max: TTL_MAX / 60 })}
            type="number"
            min={TTL_MIN / 60}
            max={TTL_MAX / 60}
            step={1}
            value={form.minutes}
            error={errors.minutes}
            onChange={(event) => patch({ minutes: event.target.value })}
            testId="restriction-minutes"
          />
        </FieldRow>
        <fieldset className="flex flex-col gap-3">
          <legend className="mb-2 text-sm font-medium text-fg">{t("restriction.scopeLegend")}</legend>
          <FieldRow gap="wide" className="sm:grid-cols-2">
            <TextField
              label={t("restriction.routeId")}
              hint={t("restriction.routeIdHint")}
              value={form.routeId}
              spellCheck={false}
              autoCapitalize="none"
              maxLength={100}
              error={errors.routeId}
              onChange={(event) => patch({ routeId: event.target.value })}
              testId="restriction-route"
            />
            <TextField
              label={t("scope.environment")}
              value={form.environment}
              spellCheck={false}
              autoCapitalize="none"
              error={errors.environment}
              onChange={(event) => patch({ environment: event.target.value })}
              testId="restriction-environment"
            />
            <TextField
              label={t("scope.host")}
              value={props.site.site.hostname}
              readOnly
              hint={t("wizard.hostHint")}
            />
            <SelectField
              label={t("scope.method")}
              value={form.method}
              onChange={(event) => patch({ method: event.target.value })}
              testId="restriction-method"
            >
              {SCOPE_METHODS.map((method) => (
                <option key={method} value={method}>
                  {method}
                </option>
              ))}
            </SelectField>
            <TextField
              label={t("scope.path")}
              value={form.path}
              spellCheck={false}
              autoCapitalize="none"
              hint={t("wizard.pathHint")}
              error={errors.path}
              onChange={(event) => patch({ path: event.target.value })}
              testId="restriction-path"
            />
          </FieldRow>
        </fieldset>
        <TextAreaField
          label={t("common.reason")}
          hint={t("common.reasonHint", { min: REASON_MIN, max: REASON_MAX })}
          value={form.reason}
          maxLength={REASON_MAX}
          error={errors.reason}
          onChange={(event) => patch({ reason: event.target.value })}
          testId="restriction-reason"
        />
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-2 text-sm font-medium text-fg">{t("restriction.targets")}</legend>
          <p className="text-xs text-muted">{t("restriction.targetsHint")}</p>
          {connectors.error !== undefined ? <ErrorNotice error={connectors.error} /> : null}
          {connectors.data === undefined && connectors.error === undefined ? <Loading /> : null}
          {connectors.data !== undefined && active.length === 0 ? (
            <Notice tone="neutral" testId="targets-none">
              {t("restriction.targetsNone")}
            </Notice>
          ) : null}
          {active.map((item) => (
            <label
              key={item.id}
              className="flex cursor-pointer items-center gap-3 rounded-md border border-line px-3 py-2 text-sm text-fg"
            >
              <input
                type="checkbox"
                checked={form.connectors.includes(item.id)}
                onChange={(event) =>
                  patch({
                    connectors: event.target.checked
                      ? [...form.connectors, item.id]
                      : form.connectors.filter((id) => id !== item.id),
                  })
                }
                className="size-4 accent-accent"
                data-testid="target-option"
                data-slug={item.slug}
              />
              <span className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{item.name}</span>
                <code className="font-mono text-xs text-muted">{item.provider}</code>
                <ModeBadge mode={item.active_mode ?? item.mode} />
              </span>
            </label>
          ))}
        </fieldset>
        <div className="flex justify-end border-t border-line pt-4">
          <Button type="submit" variant="primary" busy={busy} data-testid="preview-submit">
            {t("restriction.preview")}
          </Button>
        </div>
      </form>
    </Card>
  );
}

export function NewRestrictionPage() {
  const { t } = useApp();
  const { site } = useSession();
  const [source, setSource] = useState<{ event: string; address: string; route: string } | null>(null);
  const sourceRef = useRef(false);
  useEffect(() => {
    if (!sourceRef.current) {
      sourceRef.current = true;
      setSource(parseSource(new URLSearchParams(window.location.search)));
    }
  }, []);
  return (
    <>
      <PageHeader
        title={t("restrictions.new")}
        lead={t("restriction.newLead")}
        back={{ href: RESTRICTIONS, label: t("restrictions.back") }}
      />
      <SitePicker />
      {site !== null ? (
        <RestrictionFlow
          key={`${site.site.id}:${source?.event ?? ""}`}
          site={site}
          eventId={source?.event}
          eventAddress={source?.address}
          eventRoute={source?.route}
        />
      ) : null}
    </>
  );
}
