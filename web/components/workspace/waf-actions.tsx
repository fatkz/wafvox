"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { REVOCABLE, RevokeForm } from "@/components/restrictions/detail";
import { useToast } from "@/components/toast";
import { can } from "@/lib/permissions";
import { DataTable, EmptyState, StateBadge } from "@/components/kit";
import type { Column, DecisionState } from "@/components/kit";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import { Button, Card, Dialog, Fact, Facts, LinkButton, TextLink } from "@/components/ui";
import { ResourceView, useResource } from "@/components/workspace/context";
import { refreshMoving } from "@/lib/views/actions";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import type { EnforcementStatus, Restriction } from "@/lib/api/types";

interface ActionRow {
  key: string;
  restriction: Restriction;
  provider: string;
  slug: string;
  state: string;
  evidence: string;
  remaining: number;
  error: string;
  checked: string | null;
  overdue: boolean;
}

const TARGET_STATES: Record<string, DecisionState> = {
  confirmed: "allow",
  failed: "block",
  pending: "review",
  submitted: "review",
  revoking: "review",
  revoked: "neutral",
  expired: "neutral",
  active: "allow",
};

function rowsOf(restrictions: Restriction[]): ActionRow[] {
  return restrictions.flatMap((restriction): ActionRow[] => {
    const targets = restriction.targets ?? [];
    if (targets.length === 0) {
      return [
        {
          key: restriction.id,
          restriction,
          provider: "local",
          slug: "",
          state: restriction.local?.state ?? restriction.state,
          evidence: "",
          remaining: restriction.remaining_seconds,
          error: "",
          checked: restriction.updated_at,
          overdue: false,
        },
      ];
    }
    return targets.map((target) => ({
      key: `${restriction.id}:${target.action_id}`,
      restriction,
      provider: target.provider,
      slug: target.slug,
      state: target.state,
      evidence: target.verification_level,
      remaining: target.remaining_seconds,
      error: target.error_code,
      checked: target.checked_at,
      overdue: target.overdue,
    }));
  });
}

export function depthOf(status: EnforcementStatus): number {
  if (typeof status.depth === "number") {
    return status.depth;
  }
  return Object.values(status.depth ?? {}).reduce((sum, value) => sum + value, 0);
}

export function QueueFacts(props: { status: EnforcementStatus }) {
  const { t, duration } = useApp();
  const { status } = props;
  return (
    <Facts>
      <Fact label={t("wafActions.writes")} testId="queue-halt">
        <StateBadge state={status.halt === "" ? "allow" : status.halt === "adds" ? "review" : "block"}>
          {t(`status.halt.${status.halt === "" ? "none" : status.halt}`)}
        </StateBadge>
      </Fact>
      <Fact label={t("status.depth")}>{depthOf(status)}</Fact>
      <Fact label={t("status.oldest")}>{duration(status.oldest_age_seconds)}</Fact>
      <Fact label={t("status.overdue")}>{status.overdue_removals}</Fact>
      <Fact label={t("status.paused")}>{(status.paused_connectors ?? []).length}</Fact>
      <Fact label={t("status.alerts")}>{(status.alerts ?? []).filter((alert) => alert.open).length}</Fact>
    </Facts>
  );
}

export function WafActions() {
  const { t, time, duration, label } = useApp();
  const { site, org } = useSession();
  const toast = useToast();
  const [revoking, setRevoking] = useState<Restriction | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const mayRevoke = can(org, "restriction.approve");
  const siteId = site?.site.id ?? null;
  const restrictions = useResource(
    siteId === null ? null : `restrictions:${siteId}`,
    async (signal) =>
      refreshMoving(await api.restrictions.list(siteId ?? ""), (id) => api.restrictions.get(id, signal)),
    { live: true },
  );
  const status = useResource(
    siteId === null ? null : `enforcement:${siteId}`,
    (signal) => api.enforcement.status(siteId ?? "", signal),
    { live: true },
  );
  const columns: Column<ActionRow>[] = [
    {
      id: "address",
      header: t("restriction.address"),
      mono: true,
      cell: (row) => (
        <TextLink href={`/panel/restrictions/${encodeURIComponent(row.restriction.id)}`} testId="action-open">
          {row.restriction.address}
        </TextLink>
      ),
    },
    {
      id: "provider",
      header: t("connector.provider"),
      cell: (row) => (row.provider === "local" ? t("wafActions.local") : `${row.provider} · ${row.slug}`),
    },
    {
      id: "wanted",
      header: t("wafActions.wanted"),
      cell: (row) => label("restrictionState", row.restriction.state),
    },
    {
      id: "state",
      header: t("wafActions.confirmation"),
      cell: (row) => (
        <StateBadge state={TARGET_STATES[row.state] ?? "neutral"} testId="action-state">
          {label("targetState", row.state)}
        </StateBadge>
      ),
    },
    {
      id: "evidence",
      header: t("target.evidence"),
      cell: (row) => (row.evidence === "" ? t("common.none") : label("evidence", row.evidence)),
    },
    {
      id: "remaining",
      header: t("restriction.remaining"),
      align: "end",
      cell: (row) => duration(row.remaining),
    },
    {
      id: "error",
      header: t("target.error"),
      mono: true,
      cell: (row) =>
        row.overdue
          ? `${row.error || t("common.none")} · ${t("target.overdue")}`
          : row.error || t("common.none"),
    },
    {
      id: "checked",
      header: t("target.checked"),
      cell: (row) => <span className="tabular">{time(row.checked)}</span>,
    },
    {
      id: "undo",
      header: t("wafActions.undo"),
      cell: (row) =>
        mayRevoke && REVOCABLE.includes(row.restriction.state) ? (
          <Button
            variant="ghost"
            onClick={() => {
              setFailure(undefined);
              setRevoking(row.restriction);
            }}
            data-testid="action-revoke"
          >
            {t("revoke.open")}
          </Button>
        ) : (
          <TextLink href={`/panel/restrictions/${encodeURIComponent(row.restriction.id)}`}>
            {t("wafActions.openDetail")}
          </TextLink>
        ),
    },
  ];
  async function revoke(reason: string) {
    if (revoking === null) {
      return;
    }
    setBusy(true);
    setFailure(undefined);
    try {
      const receipt = await api.restrictions.revoke(revoking.id, reason);
      toast("ok", t("wafActions.revokeAccepted", { n: (receipt.receipts ?? []).length }));
      setRevoking(null);
      restrictions.reload();
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Screen
      crumb="nav.wafActions"
      title={t("wafActions.title")}
      lead={t("wafActions.lead")}
      actions={
        <>
          <LinkButton href="/panel/restrictions" testId="actions-panel">
            {t("wafActions.stopControls")}
          </LinkButton>
          <LinkButton href="/panel/restrictions/new" variant="primary" testId="actions-new">
            {t("restrictions.new")}
          </LinkButton>
        </>
      }
    >
      <SitePicker />
      {siteId === null ? null : (
        <>
          <Card>
            <h2 className="mb-3 text-sm font-semibold text-fg">{t("wafActions.queue")}</h2>
            <ResourceView state={status} rows={2}>
              {(data) => <QueueFacts status={data} />}
            </ResourceView>
          </Card>
          <ResourceView
            state={restrictions}
            rows={6}
            isEmpty={(data) => data.length === 0}
            empty={
              <EmptyState
                title={t("restrictions.emptyTitle")}
                lead={t("wafActions.emptyLead")}
                action={<TextLink href="/panel/restrictions/new">{t("restrictions.new")}</TextLink>}
                testId="actions-empty"
              />
            }
          >
            {(data) => (
              <DataTable
                label={t("wafActions.title")}
                columns={columns}
                rows={rowsOf(data)}
                rowKey={(row) => row.key}
                testId="actions-table"
              />
            )}
          </ResourceView>
        </>
      )}
      <Dialog
        open={revoking !== null}
        title={t("revoke.title")}
        onClose={() => setRevoking(null)}
        testId="revoke-dialog"
      >
        {revoking ? (
          <RevokeForm
            busy={busy}
            error={failure}
            onSubmit={(reason) => void revoke(reason)}
            onCancel={() => setRevoking(null)}
          />
        ) : null}
      </Dialog>
    </Screen>
  );
}
