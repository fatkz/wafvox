"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { FIREWALLS } from "@/components/connectors/list";
import {
  Chips,
  ConnectorStateBadge,
  HealthBadge,
  ModeBadge,
  NetworkWideBadge,
  QuotaText,
  ReportView,
  VersionStatusBadge,
} from "@/components/connectors/parts";
import { ConnectorWizard } from "@/components/connectors/wizard";
import { useLoad } from "@/components/hooks";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import {
  Button,
  Card,
  Dialog,
  ErrorNotice,
  Fact,
  Facts,
  LinkButton,
  Loading,
  Notice,
  PageHeader,
  BackLink,
} from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { Connector } from "@/lib/api/types";

function Back() {
  const { t } = useApp();
  return <BackLink href={FIREWALLS} label={t("firewalls.back")} />;
}

export function NewConnectorPage() {
  const { t } = useApp();
  const { site } = useSession();
  const providers = useLoad(site === null ? null : "providers", () => api.connectors.providers());
  return (
    <>
      <Back />
      <PageHeader title={t("wizard.title")} lead={t("wizard.lead")} />
      <SitePicker />
      {site === null ? null : providers.error !== undefined ? (
        <ErrorNotice error={providers.error} />
      ) : providers.data === undefined ? (
        <Loading />
      ) : (
        <ConnectorWizard key={site.site.id} site={site} providers={providers.data} />
      )}
    </>
  );
}

function useConnector(id: string) {
  const { org, sites } = useSession();
  const connector = useLoad(org === null ? null : `connector:${id}`, () => api.connectors.get(id));
  const site = connector.data
    ? (sites?.find((item) => item.site.id === connector.data?.site_id) ?? null)
    : null;
  return { connector, site, sitesReady: sites !== undefined };
}

export function EditConnectorPage(props: { id: string }) {
  const { t } = useApp();
  const { connector, site, sitesReady } = useConnector(props.id);
  const providers = useLoad("providers", () => api.connectors.providers());
  const error = connector.error ?? providers.error;
  return (
    <>
      <Back />
      <PageHeader
        title={
          connector.data ? t("wizard.editTitle", { name: connector.data.name }) : t("wizard.editTitleBare")
        }
        lead={t("wizard.editLead")}
      />
      {error !== undefined ? (
        <ErrorNotice error={error} />
      ) : connector.data === undefined || providers.data === undefined || !sitesReady ? (
        <Loading />
      ) : site === null ? (
        <Notice tone="warn">{t("site.empty")}</Notice>
      ) : (
        <ConnectorWizard site={site} providers={providers.data} existing={connector.data} />
      )}
    </>
  );
}

function Versions(props: { connector: Connector }) {
  const { t, time } = useApp();
  return (
    <ul className="flex flex-col gap-2" data-testid="version-list">
      {props.connector.versions.map((version) => (
        <li
          key={version.version}
          className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border border-line px-3 py-2 text-sm"
          data-testid="version-row"
          data-version={version.version}
        >
          <span className="font-semibold text-fg">{t("connector.versionN", { n: version.version })}</span>
          <VersionStatusBadge status={version.status} />
          <ModeBadge mode={version.mode} />
          {version.network_wide === true ? <NetworkWideBadge /> : null}
          <span className="text-muted">
            {t("connector.lastTest")}: {time(version.tested_at)}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function ConnectorDetailPage(props: { id: string }) {
  const { t, time } = useApp();
  const { connector } = useConnector(props.id);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const data = connector.data;
  const report = data?.versions.find((item) => item.report !== null)?.report ?? null;
  const wide =
    data !== undefined &&
    (data.network_wide === true ||
      data.versions.some(
        (item) =>
          item.network_wide === true && (item.status === "active" || item.version === data.latest_version),
      ));

  async function disable() {
    if (!data) {
      return;
    }
    setBusy(true);
    setFailure(undefined);
    try {
      connector.replace(await api.connectors.disable(data.id));
      setAsking(false);
    } catch (error) {
      setFailure(error);
      setAsking(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Back />
      {connector.error !== undefined ? (
        <ErrorNotice error={connector.error} />
      ) : data === undefined ? (
        <Loading />
      ) : (
        <>
          <PageHeader
            title={data.name}
            lead={t("connector.detailLead")}
            actions={
              <>
                <LinkButton href={`${FIREWALLS}/${data.id}/edit`} variant="primary" testId="connector-edit">
                  {t("connector.edit")}
                </LinkButton>
                {data.state === "active" ? (
                  <Button variant="danger" onClick={() => setAsking(true)} data-testid="connector-disable">
                    {t("connector.disable")}
                  </Button>
                ) : null}
              </>
            }
          />
          <ErrorNotice error={failure} />
          {wide ? (
            <Notice tone="bad" title={t("networkWide.connectorTitle")} testId="network-wide-warning">
              {t("networkWide.connectorLead")}
            </Notice>
          ) : null}
          <Card>
            <div className="mb-4 flex flex-wrap gap-1.5">
              <ConnectorStateBadge state={data.state} />
              <ModeBadge mode={data.active_mode ?? data.mode} />
              <HealthBadge health={data.health} />
              {wide ? <NetworkWideBadge /> : null}
            </div>
            <Facts>
              <Fact label={t("connector.provider")}>
                <code className="font-mono text-xs">{data.provider}</code>
              </Fact>
              <Fact label={t("connector.slug")}>
                <code className="font-mono text-xs">{data.slug}</code>
              </Fact>
              <Fact label={t("connector.environment")}>{data.environment}</Fact>
              <Fact label={t("connector.region")}>{data.region || t("common.none")}</Fact>
              <Fact label={t("connector.agentGroup")}>{data.agent_group || t("common.none")}</Fact>
              <Fact label={t("connector.versions")}>
                {t("connector.versionsValue", {
                  active: data.active_version ?? t("common.none"),
                  latest: data.latest_version,
                })}
              </Fact>
              <Fact label={t("connector.lastTest")}>{time(data.last_test_at)}</Fact>
              <Fact label={t("connector.quota")}>
                <QuotaText quota={data.quota} />
              </Fact>
              <Fact label={t("scope.host")}>{data.scope.host}</Fact>
              <Fact label={t("scope.method")}>{data.scope.method}</Fact>
              <Fact label={t("scope.path")}>
                <code className="font-mono text-xs">{data.scope.path}</code>
              </Fact>
            </Facts>
            <div className="mt-4">
              <p className="mb-1 text-xs font-medium text-muted">{t("connector.verifiedPermissions")}</p>
              <Chips items={data.verified_permissions ?? []} tone="ok" empty={t("connector.notTested")} />
            </div>
            {(data.missing_permissions ?? []).length > 0 ? (
              <div className="mt-3">
                <p className="mb-1 text-xs font-medium text-muted">{t("report.missing")}</p>
                <Chips items={data.missing_permissions ?? []} tone="bad" empty={t("common.none")} />
              </div>
            ) : null}
          </Card>
          <Card>
            <h2 className="mb-3 text-base font-semibold text-fg">{t("connector.settings")}</h2>
            <p className="mb-3 text-xs text-muted">{t("connector.settingsLead")}</p>
            <Facts>
              {Object.entries(data.settings)
                .sort(([left], [right]) => left.localeCompare(right))
                .map(([key, value]) => (
                  <Fact key={key} label={key}>
                    <code className="font-mono text-xs">{value}</code>
                  </Fact>
                ))}
            </Facts>
          </Card>
          <Card>
            <h2 className="mb-3 text-base font-semibold text-fg">{t("connector.versionHistory")}</h2>
            <Versions connector={data} />
          </Card>
          {report ? (
            <Card>
              <h2 className="mb-3 text-base font-semibold text-fg">{t("connector.lastReport")}</h2>
              <ReportView report={report} />
            </Card>
          ) : null}
          <Dialog
            open={asking}
            title={t("connector.disableTitle")}
            onClose={() => setAsking(false)}
            testId="disable-dialog"
          >
            <p className="text-sm text-muted">{t("connector.disableLead")}</p>
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setAsking(false)}>{t("common.cancel")}</Button>
              <Button
                variant="danger"
                busy={busy}
                onClick={() => void disable()}
                data-testid="disable-confirm"
              >
                {t("connector.disable")}
              </Button>
            </div>
          </Dialog>
        </>
      )}
    </>
  );
}
