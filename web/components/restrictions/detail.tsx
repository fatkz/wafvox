"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { ModeBadge, NetworkWideBadge } from "@/components/connectors/parts";
import { useInterval, useLoad } from "@/components/hooks";
import {
  EvidenceBadge,
  RESTRICTIONS,
  RestrictionStateBadge,
  SummaryChips,
  TargetStateBadge,
} from "@/components/restrictions/parts";
import { EndpointBadge } from "@/components/restrictions/from-event";
import { useSession } from "@/components/session";
import {
  Badge,
  Button,
  Card,
  Dialog,
  ErrorNotice,
  Fact,
  Facts,
  Loading,
  Notice,
  PageHeader,
  TextAreaField,
  BackLink,
} from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { Restriction, RevokeResult } from "@/lib/api/types";
import { REASON_MAX, REASON_MIN, isReason } from "@/lib/api/validate";

const FINISHED = ["revoked", "expired"];
export const REVOCABLE = ["requested", "active", "partial", "failed"];

function interval(data: Restriction | undefined): number {
  if (data === undefined || FINISHED.includes(data.state)) {
    return 0;
  }
  if (data.state === "requested" || data.state === "revoking" || data.summary.pending > 0) {
    return 4000;
  }
  return 20000;
}

export function RevokeForm(props: {
  busy: boolean;
  error: unknown;
  onSubmit: (reason: string) => void;
  onCancel: () => void;
}) {
  const { t } = useApp();
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const valid = isReason(reason);

  function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (valid) {
      props.onSubmit(reason.trim());
    }
  }

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4">
      <p className="text-sm text-muted">{t("revoke.lead")}</p>
      <ErrorNotice error={props.error} testId="revoke-error" />
      <TextAreaField
        label={t("common.reason")}
        hint={t("common.reasonHint", { min: REASON_MIN, max: REASON_MAX })}
        error={touched && !valid ? t("common.reasonError", { min: REASON_MIN, max: REASON_MAX }) : undefined}
        value={reason}
        maxLength={REASON_MAX}
        required
        autoFocus
        onChange={(event) => setReason(event.target.value)}
        testId="revoke-reason"
      />
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={props.onCancel}>{t("common.cancel")}</Button>
        <Button type="submit" variant="danger" busy={props.busy} data-testid="revoke-confirm">
          {t("revoke.submit")}
        </Button>
      </div>
    </form>
  );
}

export function RestrictionDetailPage(props: { id: string }) {
  const { t, time, duration, label } = useApp();
  const { org } = useSession();
  const detail = useLoad(org === null ? null : `restriction:${props.id}`, (signal) =>
    api.restrictions.get(props.id, signal),
  );
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const [receipt, setReceipt] = useState<RevokeResult | null>(null);
  const data = detail.data;
  const every = interval(data);
  useInterval(every > 0 && !asking, every || 4000, detail.reload);

  async function revoke(reason: string) {
    setBusy(true);
    setFailure(undefined);
    try {
      setReceipt(await api.restrictions.revoke(props.id, reason));
      setAsking(false);
      detail.reload();
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  const targets = data?.targets ?? [];
  const partial =
    data !== undefined &&
    (data.state === "partial" ||
      ((data.summary.failed > 0 || data.summary.overdue > 0) &&
        data.summary.confirmed + data.summary.pending > 0));

  return (
    <>
      <BackLink href={RESTRICTIONS} label={t("restrictions.back")} />
      {detail.error !== undefined && data === undefined ? (
        <ErrorNotice error={detail.error} />
      ) : data === undefined ? (
        <Loading />
      ) : (
        <div className="flex flex-col gap-6" data-testid="restriction-detail" data-state={data.state}>
          <PageHeader
            title={t("restriction.detailTitle", { address: data.address })}
            lead={t("restriction.detailLead")}
            actions={
              <>
                <Button onClick={detail.reload} data-testid="restriction-refresh">
                  {t("common.refresh")}
                </Button>
                <Button
                  variant="danger"
                  disabled={!REVOCABLE.includes(data.state)}
                  onClick={() => {
                    setFailure(undefined);
                    setAsking(true);
                  }}
                  data-testid="revoke"
                >
                  {t("revoke.open")}
                </Button>
              </>
            }
          />
          {data.stale ? (
            <Notice tone="warn" live="status" title={t("restriction.staleTitle")} testId="restriction-stale">
              {t("restriction.staleLead", {
                reason: label("staleReason", data.stale_reason ?? "", "restriction.staleOther"),
                at: time(data.updated_at),
              })}
            </Notice>
          ) : null}
          {detail.error !== undefined ? <ErrorNotice error={detail.error} testId="refresh-error" /> : null}
          {receipt !== null ? (
            <Notice tone="info" live="status" title={t("revoke.acceptedTitle")} testId="revoke-accepted">
              {t("revoke.acceptedLead", { n: (receipt.receipts ?? []).length })}{" "}
              <code className="font-mono text-xs">{receipt.operation_id}</code>
            </Notice>
          ) : null}
          {partial ? (
            <Notice tone="warn" live="status" title={t("restriction.partialTitle")} testId="partial-notice">
              {t("restriction.partialLead", {
                confirmed: data.summary.confirmed,
                failed: data.summary.failed,
                overdue: data.summary.overdue,
                total: data.summary.targets,
              })}
            </Notice>
          ) : null}
          <Card>
            <div className="mb-4 flex flex-wrap items-center gap-2">
              <RestrictionStateBadge state={data.state} live />
              {data.network_wide === true ? <NetworkWideBadge /> : null}
              <SummaryChips summary={data.summary} />
            </div>
            <Facts>
              <Fact label={t("restriction.address")}>
                <code className="font-mono">{data.address}</code>
              </Fact>
              <Fact label={t("restriction.routeId")}>
                <code className="font-mono text-xs">{data.route_id}</code>
              </Fact>
              <Fact label={t("restriction.route")}>
                <code className="font-mono text-xs">{`${data.scope.method} ${data.scope.host}${data.scope.path}`}</code>
              </Fact>
              <Fact label={t("scope.environment")}>{data.scope.environment}</Fact>
              <Fact label={t("restriction.expires")}>{time(data.expires_at)}</Fact>
              <Fact label={t("restriction.remaining")} testId="restriction-remaining">
                {duration(data.remaining_seconds)}
              </Fact>
              <Fact label={t("restriction.created")}>{time(data.created_at)}</Fact>
              <Fact label={t("restriction.updated")}>{time(data.updated_at)}</Fact>
              <Fact label={t("common.reason")}>{data.reason}</Fact>
              {data.revoke_reason ? <Fact label={t("revoke.reason")}>{data.revoke_reason}</Fact> : null}
              {data.event_id ? (
                <Fact label={t("preview.event")} testId="restriction-event">
                  <code className="font-mono text-xs">{data.event_id}</code>
                </Fact>
              ) : null}
            </Facts>
          </Card>
          <Card testId="local-result">
            <h2 className="mb-3 text-base font-semibold text-fg">{t("restriction.local")}</h2>
            {data.local === null ? (
              <p className="text-sm text-muted">{t("restriction.localNone")}</p>
            ) : (
              <Facts>
                <Fact label={t("restriction.localState")} testId="local-state">
                  {label("localState", data.local.state)}
                </Fact>
                <Fact label={t("restriction.localStarts")}>{time(data.local.starts_at)}</Fact>
                <Fact label={t("restriction.localExpires")}>{time(data.local.expires_at)}</Fact>
                <Fact label={t("restriction.localId")}>
                  <code className="font-mono text-xs">{data.local_id || t("common.none")}</code>
                </Fact>
              </Facts>
            )}
          </Card>
          <section aria-label={t("restriction.targetsTitle")} className="flex flex-col gap-3">
            <h2 className="text-base font-semibold text-fg">{t("restriction.targetsTitle")}</h2>
            <p className="text-sm text-muted">{t("restriction.evidenceLead")}</p>
            {targets.length === 0 ? (
              <Card testId="targets-empty">
                <p className="text-sm text-muted">{t("restriction.targetsEmpty")}</p>
              </Card>
            ) : (
              <ul className="flex flex-col gap-3" data-testid="target-list">
                {targets.map((target) => (
                  <li key={target.action_id}>
                    <Card testId="target-row" labelledBy={`target-${target.action_id}`}>
                      <div
                        className="flex flex-wrap items-center gap-2"
                        data-testid="target-head"
                        data-state={target.state}
                        data-slug={target.slug}
                        data-overdue={String(target.overdue)}
                      >
                        <h3 id={`target-${target.action_id}`} className="text-sm font-semibold text-fg">
                          {target.slug}
                        </h3>
                        <code className="font-mono text-xs text-muted">{target.provider}</code>
                        <ModeBadge mode={target.mode} />
                        {target.network_wide === true ? <NetworkWideBadge /> : null}
                        <TargetStateBadge state={target.state} />
                        {target.overdue ? (
                          <Badge tone="warn" testId="target-overdue">
                            {t("target.overdue")}
                          </Badge>
                        ) : null}
                      </div>
                      <div className="mt-3">
                        <Facts>
                          <Fact label={t("target.evidence")}>
                            <EvidenceBadge level={target.verification_level} />
                          </Fact>
                          <Fact label={t("target.endpoint")}>
                            <EndpointBadge endpoint={target.endpoint} />
                          </Fact>
                          <Fact label={t("target.remote")} testId="target-remote">
                            <code className="font-mono text-xs">{target.remote_ref || t("common.none")}</code>
                          </Fact>
                          <Fact label={t("target.checked")}>{time(target.checked_at)}</Fact>
                          <Fact label={t("restriction.remaining")}>{duration(target.remaining_seconds)}</Fact>
                          <Fact label={t("target.attempts")} testId="target-attempts">
                            {target.attempts}
                          </Fact>
                          <Fact label={t("target.error")} testId="target-error">
                            {target.error_code ? (
                              <code className="rounded bg-bad-bg px-1.5 py-0.5 font-mono text-xs text-bad-fg">
                                {target.error_code}
                              </code>
                            ) : (
                              t("common.none")
                            )}
                          </Fact>
                          <Fact label={t("connector.versionLabel")}>{target.connector_version}</Fact>
                        </Facts>
                      </div>
                    </Card>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <Dialog
            open={asking}
            title={t("revoke.title")}
            onClose={() => setAsking(false)}
            testId="revoke-dialog"
          >
            <RevokeForm
              busy={busy}
              error={failure}
              onSubmit={(reason) => void revoke(reason)}
              onCancel={() => setAsking(false)}
            />
          </Dialog>
        </div>
      )}
    </>
  );
}
