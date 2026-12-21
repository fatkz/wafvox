"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { DataTable, EmptyState, StateBadge } from "@/components/kit";
import type { Column } from "@/components/kit";
import { useReauth } from "@/components/reauth";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import { useToast } from "@/components/toast";
import { Button, Card, Dialog, ErrorNotice, LinkButton, TextAreaField, TextLink } from "@/components/ui";
import { ResourceView, useResource } from "@/components/workspace/context";
import { JoinTokens } from "@/components/workspace/jointokens";
import { Screen } from "@/components/workspace/shell";
import { QueueFacts } from "@/components/workspace/waf-actions";
import { api } from "@/lib/api/browser";
import type { Agent, Connector } from "@/lib/api/types";
import { REASON_MAX, REASON_MIN, isReason } from "@/lib/api/validate";
import { can } from "@/lib/permissions";
import { agentOrigin } from "@/lib/views/jointokens";

const DAY = 86_400_000;
const EXPIRY_WARNING_DAYS = 7;

function daysLeft(agent: Agent, now: number): number | null {
  const expiry = new Date(agent.certificate?.not_after ?? "").getTime();
  return Number.isNaN(expiry) ? null : Math.floor((expiry - now) / DAY);
}

function RevokeForm(props: { agent: Agent; onDone: (revoked: boolean) => void }) {
  const { t } = useApp();
  const { guard, dialog } = useReauth();
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const valid = isReason(reason);
  async function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (!valid) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await guard(() => api.agents.revoke(props.agent.id, reason.trim()));
      props.onDone(true);
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }
  return (
    <>
      {dialog}
      <form onSubmit={submit} noValidate className="flex flex-col gap-4">
        <p className="text-sm text-muted">{t("integrations.revokeLead", { name: props.agent.name })}</p>
        <ErrorNotice error={error} testId="agent-revoke-error" />
        <TextAreaField
          label={t("common.reason")}
          hint={t("common.reasonHint", { min: REASON_MIN, max: REASON_MAX })}
          error={
            touched && !valid ? t("common.reasonError", { min: REASON_MIN, max: REASON_MAX }) : undefined
          }
          value={reason}
          maxLength={REASON_MAX}
          required
          autoFocus
          onChange={(event) => setReason(event.target.value)}
          testId="agent-revoke-reason"
        />
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={() => props.onDone(false)}>{t("common.cancel")}</Button>
          <Button type="submit" variant="danger" busy={busy} data-testid="agent-revoke-submit">
            {t("integrations.revoke")}
          </Button>
        </div>
      </form>
    </>
  );
}

export function Integrations() {
  const { t, time, label } = useApp();
  const { org, site } = useSession();
  const toast = useToast();
  const siteId = site?.site.id ?? null;
  const [loadedAt] = useState(() => Date.now());
  const [revoking, setRevoking] = useState<Agent | null>(null);
  const agents = useResource(
    siteId === null ? null : `agents:${siteId}`,
    (signal) => api.agents.list(siteId ?? "", signal),
    { live: true },
  );
  const connectors = useResource(siteId === null ? null : `connectors:${siteId}`, () =>
    api.connectors.list(siteId ?? ""),
  );
  const status = useResource(
    siteId === null ? null : `enforcement:${siteId}`,
    (signal) => api.enforcement.status(siteId ?? "", signal),
    { live: true },
  );
  const mayRevoke = can(org, "agent.revoke");

  const agentColumns: Column<Agent>[] = [
    {
      id: "name",
      header: t("integrations.agent"),
      cell: (row) => <span className="font-medium">{row.name}</span>,
    },
    {
      id: "connected",
      header: t("integrations.link"),
      cell: (row) => (
        <StateBadge
          state={row.status === "revoked" ? "block" : row.connected ? "allow" : "review"}
          testId="agent-link"
        >
          {row.status === "revoked"
            ? t("integrations.revoked")
            : row.connected
              ? t("integrations.connected")
              : t("integrations.notConnected")}
        </StateBadge>
      ),
    },
    {
      id: "origin",
      header: t("integrations.origin"),
      cell: (row) => {
        const origin = agentOrigin(row);
        return (
          <span className="flex flex-col" data-testid="agent-origin">
            <span>{label("agentOrigin", origin.kind)}</span>
            {origin.label ? <span className="text-xs text-muted">{origin.label}</span> : null}
            {row.inactive ? (
              <span className="text-xs font-medium text-warn-fg" data-testid="agent-inactive">
                {t("integrations.inactive")}
              </span>
            ) : null}
          </span>
        );
      },
    },
    { id: "health", header: t("integrations.health"), cell: (row) => label("agentHealth", row.health) },
    {
      id: "version",
      header: t("integrations.version"),
      mono: true,
      cell: (row) => row.version || t("common.none"),
    },
    {
      id: "policy",
      header: t("integrations.policyVersion"),
      mono: true,
      cell: (row) => row.policy_version || t("common.none"),
    },
    {
      id: "certificate",
      header: t("integrations.certificate"),
      cell: (row) => {
        const days = daysLeft(row, loadedAt);
        if (days === null) {
          return t("common.none");
        }
        return (
          <StateBadge state={days < 0 ? "block" : days <= EXPIRY_WARNING_DAYS ? "review" : "neutral"}>
            {days < 0 ? t("integrations.certificateExpired") : t("integrations.certificateDays", { n: days })}
          </StateBadge>
        );
      },
    },
    {
      id: "seen",
      header: t("integrations.lastSeen"),
      cell: (row) => <span className="tabular">{time(row.last_seen_at)}</span>,
    },
    ...(mayRevoke
      ? [
          {
            id: "revoke",
            header: t("integrations.actions"),
            cell: (row: Agent) => (
              <Button
                variant="ghost"
                disabled={row.status === "revoked"}
                onClick={() => setRevoking(row)}
                data-testid="agent-revoke"
              >
                {t("integrations.revoke")}
              </Button>
            ),
          } satisfies Column<Agent>,
        ]
      : []),
  ];

  const connectorColumns: Column<Connector>[] = [
    {
      id: "name",
      header: t("connector.name"),
      cell: (row) => (
        <TextLink href={`/panel/integrations/firewalls/${encodeURIComponent(row.id)}`}>{row.name}</TextLink>
      ),
    },
    { id: "provider", header: t("connector.provider"), cell: (row) => row.provider },
    { id: "state", header: t("connector.state"), cell: (row) => label("connectorState", row.state) },
    { id: "mode", header: t("connector.mode"), cell: (row) => label("mode", row.active_mode ?? row.mode) },
    { id: "health", header: t("integrations.health"), cell: (row) => label("health", row.health) },
    {
      id: "scope",
      header: t("integrations.scopeTest"),
      cell: (row) => (
        <StateBadge state={row.scope_ok === true ? "allow" : row.scope_ok === false ? "review" : "neutral"}>
          {row.scope_ok === true
            ? t("report.scopeProven")
            : row.scope_ok === false
              ? t("report.scopeNotProven")
              : t("connector.notTested")}
        </StateBadge>
      ),
    },
    {
      id: "tested",
      header: t("connector.lastTest"),
      cell: (row) => <span className="tabular">{time(row.last_test_at)}</span>,
    },
  ];

  return (
    <Screen
      crumb="nav.integrationsHub"
      title={t("integrations.title")}
      lead={t("integrations.lead")}
      actions={
        <>
          <LinkButton href="/app/onboarding">{t("integrations.addAgent")}</LinkButton>
          <LinkButton href="/panel/integrations/firewalls" variant="primary" testId="integrations-firewalls">
            {t("integrations.manageFirewalls")}
          </LinkButton>
        </>
      }
    >
      <SitePicker />
      {siteId === null ? null : (
        <>
          <h2 className="text-sm font-semibold text-fg">{t("integrations.agents")}</h2>
          <ResourceView
            state={agents}
            rows={3}
            isEmpty={(data) => data.length === 0}
            empty={
              <EmptyState
                title={t("integrations.agentsEmpty")}
                lead={t("integrations.agentsEmptyLead")}
                action={<TextLink href="/app/onboarding">{t("nav.onboarding")}</TextLink>}
                testId="agents-empty"
              />
            }
          >
            {(data) => (
              <DataTable
                label={t("integrations.agents")}
                columns={agentColumns}
                rows={data}
                rowKey={(row) => row.id}
                testId="agents-table"
              />
            )}
          </ResourceView>
          <JoinTokens
            key={siteId}
            site={siteId}
            manage={can(org, "org.update")}
            verified={site?.site.verified !== false}
          />
          <h2 className="text-sm font-semibold text-fg">{t("integrations.connectors")}</h2>
          <ResourceView
            state={connectors}
            rows={3}
            isEmpty={(data) => data.length === 0}
            empty={
              <EmptyState
                title={t("firewalls.emptyTitle")}
                lead={t("integrations.connectorsEmptyLead")}
                action={<TextLink href="/panel/integrations/firewalls/new">{t("firewalls.add")}</TextLink>}
                testId="connectors-none"
              />
            }
          >
            {(data) => (
              <DataTable
                label={t("integrations.connectors")}
                columns={connectorColumns}
                rows={data}
                rowKey={(row) => row.id}
                testId="connectors-table"
              />
            )}
          </ResourceView>
          <Card>
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-sm font-semibold text-fg">{t("integrations.queue")}</h2>
              <TextLink href="/panel/restrictions">{t("integrations.writeSwitch")}</TextLink>
            </div>
            <ResourceView state={status} rows={2}>
              {(data) => <QueueFacts status={data} />}
            </ResourceView>
          </Card>
        </>
      )}
      <Dialog
        open={revoking !== null}
        title={t("integrations.revokeTitle")}
        onClose={() => setRevoking(null)}
        testId="agent-revoke-dialog"
      >
        {revoking ? (
          <RevokeForm
            agent={revoking}
            onDone={(revoked) => {
              setRevoking(null);
              if (revoked) {
                toast("ok", t("integrations.revokedToast"));
                agents.reload();
              }
            }}
          />
        ) : null}
      </Dialog>
    </Screen>
  );
}
