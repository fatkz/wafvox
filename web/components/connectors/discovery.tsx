"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { Button, Card, ErrorNotice, Notice } from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { DesignerResource, Discovery, Limit } from "@/lib/api/types";

function IssueList(props: { issues: Limit[] }) {
  const { t } = useApp();
  if (props.issues.length === 0) return null;
  return (
    <div className="flex flex-col gap-1" data-testid="discovery-issues">
      <h4 className="text-xs font-medium text-muted">{t("discovery.issues")}</h4>
      {props.issues.map((issue, index) => (
        <p key={index} className="text-xs text-muted">
          <code className="font-mono text-bad-fg">{issue.code}</code> {issue.detail}
        </p>
      ))}
    </div>
  );
}

function ResourceRow(props: {
  resource: DesignerResource;
  onPick: (settings: Record<string, string>) => void;
}) {
  const { t } = useApp();
  const { resource, onPick } = props;
  return (
    <tr
      className="border-b border-line align-top text-xs"
      data-testid="discovery-row"
      data-kind={resource.kind}
      data-id={resource.id}
    >
      <td className="py-2 pr-3 font-mono text-muted">{resource.kind}</td>
      <td className="py-2 pr-3 font-mono text-fg">{resource.id}</td>
      <td className="py-2 pr-3 text-fg">{resource.name}</td>
      <td className="py-2 pr-3 text-muted">{resource.detail}</td>
      <td className="py-2">
        {resource.selectable ? (
          <Button onClick={() => onPick(resource.settings)} data-testid={`pick-${resource.id}`}>
            {t("discovery.pick")}
          </Button>
        ) : null}
      </td>
    </tr>
  );
}

export function DiscoveryPanel(props: {
  connectorId: string;
  settings?: Record<string, string>;
  onPick: (settings: Record<string, string>) => void;
}) {
  const { t } = useApp();
  const [result, setResult] = useState<Discovery | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const [picked, setPicked] = useState(false);

  async function discover() {
    setBusy(true);
    setFailure(undefined);
    setPicked(false);
    try {
      setResult(await api.connectors.discover(props.connectorId, props.settings));
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  function pick(settings: Record<string, string>) {
    props.onPick(settings);
    setPicked(true);
  }

  return (
    <div className="flex flex-col gap-3" data-testid="discovery-panel">
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" busy={busy} onClick={() => void discover()} data-testid="discovery-run">
          {t("discovery.run")}
        </Button>
        {busy ? <span className="text-xs text-muted">{t("discovery.running")}</span> : null}
      </div>
      <ErrorNotice error={failure} testId="discovery-error" />
      {picked ? (
        <Notice tone="ok" testId="discovery-picked">
          {t("discovery.picked")}
        </Notice>
      ) : null}
      {result ? (
        <Card>
          <IssueList issues={result.issues} />
          {result.truncated ? (
            <Notice tone="warn" testId="discovery-truncated">
              {t("discovery.truncated")}
            </Notice>
          ) : null}
          {result.resources.length === 0 ? (
            <p className="text-sm text-muted">{t("discovery.empty")}</p>
          ) : (
            <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={t("discovery.title")}>
              <table className="w-full min-w-[30rem] border-collapse text-left" data-testid="discovery-table">
                <thead>
                  <tr className="border-b border-line text-xs text-muted">
                    <th className="py-2 pr-3 font-medium">Kind</th>
                    <th className="py-2 pr-3 font-medium">ID</th>
                    <th className="py-2 pr-3 font-medium">Name</th>
                    <th className="py-2 pr-3 font-medium">Detail</th>
                    <th className="py-2 font-medium" />
                  </tr>
                </thead>
                <tbody>
                  {result.resources.map((resource) => (
                    <ResourceRow key={resource.kind + ":" + resource.id} resource={resource} onPick={pick} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      ) : null}
    </div>
  );
}
