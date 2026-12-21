"use client";

import { useApp } from "@/components/app";
import {
  Chips,
  ConnectorStateBadge,
  HealthBadge,
  ModeBadge,
  NetworkWideBadge,
  QuotaText,
} from "@/components/connectors/parts";
import { useLoad } from "@/components/hooks";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import {
  Card,
  ErrorNotice,
  Fact,
  Facts,
  LinkButton,
  Loading,
  Notice,
  PageHeader,
  TextLink,
} from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { Connector, Provider } from "@/lib/api/types";

export const FIREWALLS = "/panel/integrations/firewalls";

function ConnectorCard(props: { connector: Connector; providers: Provider[] }) {
  const { t, time } = useApp();
  const { connector } = props;
  const provider = props.providers.find((item) => item.id === connector.provider);
  return (
    <li>
      <Card testId="connector-card">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-fg">
              <TextLink href={`${FIREWALLS}/${connector.id}`} testId="connector-link">
                {connector.name}
              </TextLink>
            </h2>
            <p className="mt-0.5 text-sm text-muted">
              {provider ? `${provider.name} · ` : ""}
              <code className="font-mono text-xs">{connector.provider}</code>
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            <ConnectorStateBadge state={connector.state} />
            <ModeBadge mode={connector.active_mode ?? connector.mode} />
            <HealthBadge health={connector.health} />
            {connector.network_wide === true ? <NetworkWideBadge /> : null}
          </div>
        </div>
        <div className="mt-4">
          <Facts>
            <Fact label={t("connector.environment")}>{connector.environment}</Fact>
            <Fact label={t("connector.region")}>{connector.region || t("common.none")}</Fact>
            <Fact label={t("connector.agentGroup")}>{connector.agent_group || t("common.none")}</Fact>
            <Fact label={t("connector.versions")} testId="connector-versions">
              {t("connector.versionsValue", {
                active: connector.active_version ?? t("common.none"),
                latest: connector.latest_version,
              })}
            </Fact>
            <Fact label={t("connector.lastTest")}>{time(connector.last_test_at)}</Fact>
            <Fact label={t("connector.quota")}>
              <QuotaText quota={connector.quota} />
            </Fact>
          </Facts>
        </div>
        <div className="mt-4">
          <p className="mb-1 text-xs font-medium text-muted">{t("connector.verifiedPermissions")}</p>
          <Chips
            items={connector.verified_permissions ?? []}
            tone="ok"
            testId="connector-permissions"
            empty={t("connector.notTested")}
          />
        </div>
      </Card>
    </li>
  );
}

export function ConnectorList() {
  const { t } = useApp();
  const { site } = useSession();
  const siteId = site?.site.id ?? null;
  const connectors = useLoad(siteId === null ? null : `connectors:${siteId}`, () =>
    api.connectors.list(siteId ?? ""),
  );
  const providers = useLoad(siteId === null ? null : "providers", () => api.connectors.providers());
  return (
    <>
      <PageHeader
        title={t("firewalls.title")}
        lead={t("firewalls.lead")}
        actions={
          site ? (
            <LinkButton href={`${FIREWALLS}/new`} variant="primary" testId="add-connection">
              {t("firewalls.add")}
            </LinkButton>
          ) : null
        }
      />
      <SitePicker />
      <Notice tone="info">{t("firewalls.dryRunNote")}</Notice>
      {site === null ? null : connectors.error !== undefined ? (
        <ErrorNotice error={connectors.error} />
      ) : connectors.data === undefined ? (
        <Loading />
      ) : connectors.data.length === 0 ? (
        <Card testId="connectors-empty">
          <h2 className="text-base font-semibold text-fg">{t("firewalls.emptyTitle")}</h2>
          <p className="mt-1 text-sm text-muted">{t("firewalls.emptyLead")}</p>
        </Card>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="connector-list">
          {connectors.data.map((connector) => (
            <ConnectorCard key={connector.id} connector={connector} providers={providers.data ?? []} />
          ))}
        </ul>
      )}
    </>
  );
}
