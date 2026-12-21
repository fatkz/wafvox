"use client";

import { useApp } from "@/components/app";
import { Badge, Fact, Facts, IssueList, Notice } from "@/components/ui";
import type { Tone } from "@/components/ui";
import type { Capabilities, Quota, Report } from "@/lib/api/types";

const HEALTH_TONES: Record<string, Tone> = { ok: "ok", degraded: "warn", failing: "bad", unknown: "neutral" };
const VERSION_TONES: Record<string, Tone> = {
  draft: "neutral",
  tested: "info",
  active: "ok",
  superseded: "neutral",
  failed: "bad",
};
const STATE_TONES: Record<string, Tone> = { draft: "neutral", active: "ok", disabled: "warn" };

const CAPABILITY_KEYS = [
  "block",
  "remove",
  "read_membership",
  "publish_list",
  "route_scope",
  "local_expiry",
  "provider_expiry",
  "ipv4",
  "ipv6",
] as const satisfies readonly (keyof Capabilities)[];

export function ModeBadge(props: { mode: string }) {
  const { label } = useApp();
  return (
    <Badge tone={props.mode === "live" ? "warn" : "info"} testId="mode-badge" data={{ mode: props.mode }}>
      {label("mode", props.mode)}
    </Badge>
  );
}

export function HealthBadge(props: { health: string }) {
  const { label } = useApp();
  return (
    <Badge
      tone={HEALTH_TONES[props.health] ?? "neutral"}
      testId="health-badge"
      data={{ health: props.health }}
    >
      {label("health", props.health)}
    </Badge>
  );
}

export function ConnectorStateBadge(props: { state: string }) {
  const { label } = useApp();
  return (
    <Badge
      tone={STATE_TONES[props.state] ?? "neutral"}
      testId="connector-state"
      data={{ state: props.state }}
    >
      {label("connectorState", props.state)}
    </Badge>
  );
}

export function VersionStatusBadge(props: { status: string }) {
  const { label } = useApp();
  return (
    <Badge
      tone={VERSION_TONES[props.status] ?? "neutral"}
      testId="version-status"
      data={{ status: props.status }}
    >
      {label("versionStatus", props.status)}
    </Badge>
  );
}

export function YesNo(props: { value: boolean; testId?: string }) {
  const { t } = useApp();
  return (
    <Badge tone={props.value ? "ok" : "bad"} testId={props.testId} data={{ value: String(props.value) }}>
      {props.value ? t("common.yes") : t("common.no")}
    </Badge>
  );
}

export function QuotaText(props: { quota: Quota | null | undefined }) {
  const { t } = useApp();
  if (!props.quota) {
    return <>{t("common.none")}</>;
  }
  return <>{t("connector.quotaValue", { used: props.quota.used, limit: props.quota.limit })}</>;
}

export function Chips(props: {
  items: string[];
  tone?: Tone;
  testId?: string;
  empty: string;
  label?: string;
}) {
  if (props.items.length === 0) {
    return <span className="text-sm text-muted">{props.empty}</span>;
  }
  return (
    <ul className="flex flex-wrap gap-1.5" aria-label={props.label} data-testid={props.testId}>
      {props.items.map((item) => (
        <li key={item}>
          <Badge tone={props.tone ?? "neutral"}>
            <code className="font-mono font-medium">{item}</code>
          </Badge>
        </li>
      ))}
    </ul>
  );
}

export function ReportView(props: { report: Report }) {
  const { t, time, label } = useApp();
  const { report } = props;
  const capabilities = report.capabilities;
  const available = CAPABILITY_KEYS.filter((key) => capabilities[key]);
  const unavailable = CAPABILITY_KEYS.filter((key) => !capabilities[key]);
  const limits = capabilities.limits ?? [];
  const scopeIssues = report.scope_issues ?? [];
  const missing = report.missing ?? [];
  return (
    <div className="flex flex-col gap-5" data-testid="test-report">
      <Facts>
        <Fact label={t("report.reachable")}>
          <YesNo value={report.reachable} testId="report-reachable" />
        </Fact>
        <Fact label={t("report.authorized")}>
          <YesNo value={report.authorized} testId="report-authorized" />
        </Fact>
        <Fact label={t("report.plan")} testId="report-plan">
          {report.plan ? report.plan : t("common.none")}
        </Fact>
        <Fact label={t("report.quota")} testId="report-quota">
          <QuotaText quota={report.quota} />
        </Fact>
        <Fact label={t("report.checkedAt")}>{time(report.checked_at)}</Fact>
      </Facts>
      <section aria-label={t("report.permissions")} className="flex flex-col gap-3">
        <h3 className="text-sm font-semibold text-fg">{t("report.permissions")}</h3>
        <div>
          <p className="mb-1 text-xs font-medium text-muted">{t("report.granted")}</p>
          <Chips
            items={report.granted ?? []}
            tone="ok"
            testId="report-granted"
            empty={t("common.none")}
            label={t("report.granted")}
          />
        </div>
        <div>
          <p className="mb-1 text-xs font-medium text-muted">{t("report.missing")}</p>
          <Chips
            items={missing}
            tone="bad"
            testId="report-missing"
            empty={t("report.missingNone")}
            label={t("report.missing")}
          />
        </div>
        {missing.length > 0 ? (
          <Notice tone="bad" live="alert" testId="report-missing-notice">
            {t("report.missingLead", { n: missing.length })}
          </Notice>
        ) : null}
      </section>
      <section aria-label={t("report.scope")} className="flex flex-col gap-2">
        <h3 className="text-sm font-semibold text-fg">{t("report.scope")}</h3>
        <div>
          <Badge
            tone={report.scope_ok ? "ok" : "warn"}
            testId="report-scope"
            data={{ ok: String(report.scope_ok) }}
          >
            {report.scope_ok ? t("report.scopeProven") : t("report.scopeNotProven")}
          </Badge>
        </div>
        <IssueList issues={scopeIssues} testId="report-scope-issues" />
      </section>
      <section aria-label={t("report.capabilities")} className="flex flex-col gap-3">
        <h3 className="text-sm font-semibold text-fg">{t("report.capabilities")}</h3>
        {capabilities.notify_only ? <Notice tone="warn">{t("report.notifyOnly")}</Notice> : null}
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <p className="mb-1 text-xs font-medium text-muted">{t("report.available")}</p>
            <ul className="flex flex-col gap-1" data-testid="report-available">
              {available.map((key) => (
                <li key={key} className="text-sm text-fg" data-capability={key}>
                  {label("cap", key)}
                </li>
              ))}
              {available.length === 0 ? <li className="text-sm text-muted">{t("common.none")}</li> : null}
            </ul>
          </div>
          <div>
            <p className="mb-1 text-xs font-medium text-muted">{t("report.unavailable")}</p>
            <ul className="flex flex-col gap-1" data-testid="report-unavailable">
              {unavailable.map((key) => (
                <li key={key} className="text-sm text-fg" data-capability={key}>
                  {label("cap", key)}
                </li>
              ))}
              {unavailable.length === 0 ? <li className="text-sm text-muted">{t("common.none")}</li> : null}
            </ul>
          </div>
        </div>
        <div>
          <p className="mb-1 text-xs font-medium text-muted">{t("report.limits")}</p>
          {limits.length === 0 ? (
            <p className="text-sm text-muted">{t("report.limitsNone")}</p>
          ) : (
            <IssueList issues={limits} testId="report-limits" />
          )}
        </div>
        <div>
          <p className="mb-1 text-xs font-medium text-muted">{t("report.required")}</p>
          <Chips items={capabilities.permissions ?? []} empty={t("common.none")} />
        </div>
      </section>
    </div>
  );
}

export function NetworkWideBadge() {
  const { t } = useApp();
  return (
    <Badge tone="bad" testId="network-wide-badge">
      {t("networkWide.badge")}
    </Badge>
  );
}
