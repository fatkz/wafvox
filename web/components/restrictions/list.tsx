"use client";

import { useApp } from "@/components/app";
import { NetworkWideBadge } from "@/components/connectors/parts";
import { useLoad } from "@/components/hooks";
import { RESTRICTIONS, RestrictionStateBadge, SummaryChips } from "@/components/restrictions/parts";
import { EnforcementPanel } from "@/components/restrictions/status";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import {
  Badge,
  Card,
  ErrorNotice,
  Fact,
  Facts,
  LinkButton,
  Loading,
  PageHeader,
  TextLink,
} from "@/components/ui";
import { api } from "@/lib/api/browser";

export function RestrictionList() {
  const { t, time, duration } = useApp();
  const { site } = useSession();
  const siteId = site?.site.id ?? null;
  const list = useLoad(siteId === null ? null : `restrictions:${siteId}`, () =>
    api.restrictions.list(siteId ?? ""),
  );
  return (
    <>
      <PageHeader
        title={t("restrictions.title")}
        lead={t("restrictions.lead")}
        actions={
          site ? (
            <LinkButton href={`${RESTRICTIONS}/new`} variant="primary" testId="new-restriction">
              {t("restrictions.new")}
            </LinkButton>
          ) : null
        }
      />
      <SitePicker />
      {siteId !== null ? <EnforcementPanel key={siteId} siteId={siteId} /> : null}
      {siteId === null ? null : list.error !== undefined ? (
        <ErrorNotice error={list.error} />
      ) : list.data === undefined ? (
        <Loading />
      ) : list.data.length === 0 ? (
        <Card testId="restrictions-empty">
          <h2 className="text-base font-semibold text-fg">{t("restrictions.emptyTitle")}</h2>
          <p className="mt-1 text-sm text-muted">{t("restrictions.emptyLead")}</p>
        </Card>
      ) : (
        <ul className="flex flex-col gap-3" data-testid="restriction-list">
          {list.data.map((item) => (
            <li key={item.id}>
              <Card testId="restriction-card">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <h2 className="text-base font-semibold text-fg">
                    <TextLink href={`${RESTRICTIONS}/${item.id}`} testId="restriction-link">
                      <span className="font-mono">{item.address}</span>
                    </TextLink>
                  </h2>
                  <div className="flex flex-wrap gap-1.5">
                    <RestrictionStateBadge state={item.state} />
                    {item.network_wide === true ? <NetworkWideBadge /> : null}
                    {item.stale ? (
                      <Badge tone="warn" testId="restriction-stale">
                        {t("restriction.snapshot")}
                      </Badge>
                    ) : null}
                  </div>
                </div>
                <div className="mt-3">
                  <Facts>
                    <Fact label={t("restriction.route")}>
                      <code className="font-mono text-xs">{`${item.scope.method} ${item.scope.path}`}</code>
                    </Fact>
                    <Fact label={t("restriction.remaining")}>{duration(item.remaining_seconds)}</Fact>
                    <Fact label={t("restriction.expires")}>{time(item.expires_at)}</Fact>
                    <Fact label={t("restriction.updated")}>{time(item.updated_at)}</Fact>
                    <Fact label={t("common.reason")}>{item.reason}</Fact>
                  </Facts>
                </div>
                <div className="mt-3">
                  <SummaryChips summary={item.summary} />
                </div>
              </Card>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
