"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { Badge, Button, Card, ErrorNotice, Notice } from "@/components/ui";
import { VersionStatusBadge, ModeBadge } from "@/components/connectors/parts";
import { api } from "@/lib/api/browser";
import type { Connector, ConnectorVersion, Provider } from "@/lib/api/types";

interface DiffChange {
  pointer: string;
  kind: string;
  before?: string;
  after?: string;
}

export function VersionRollback(props: {
  connector: Connector;
  provider: Provider | undefined;
  onRollback: (connector: Connector) => void;
}) {
  const { t } = useApp();
  const { connector } = props;
  const [selected, setSelected] = useState<ConnectorVersion | null>(null);
  const [diff, setDiff] = useState<DiffChange[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(undefined);
  const [done, setDone] = useState(false);

  const latest = connector.versions.find((item) => item.version === connector.latest_version);
  const older = connector.versions.filter((item) => item.version !== connector.latest_version);

  async function showDiff(version: ConnectorVersion) {
    setSelected(version);
    setDiff(null);
    setDone(false);
    setFailure(undefined);
    if (version.template && latest?.template && props.provider?.custom) {
      setBusy(true);
      try {
        const result = await api.designer.diff(
          connector.provider,
          latest.template,
          connector.provider,
          version.template,
        );
        setDiff(result.changes);
      } catch (error) {
        setFailure(error);
      } finally {
        setBusy(false);
      }
    }
  }

  async function restore() {
    if (!selected) return;
    setBusy(true);
    setFailure(undefined);
    try {
      const body: Record<string, unknown> = {
        name: connector.name,
        mode: selected.mode,
        scope: selected.scope,
        settings: selected.settings,
      };
      if (selected.template !== undefined && selected.template !== null) {
        body.template = selected.template;
      }
      const restored = await api.connectors.update(connector.id, connector.latest_version, body);
      setDone(true);
      props.onRollback(restored);
    } catch (error) {
      setFailure(error);
    } finally {
      setBusy(false);
    }
  }

  if (older.length === 0) return null;

  return (
    <fieldset className="flex flex-col gap-3">
      <legend className="mb-2 text-sm font-medium text-fg">{t("designer.versions")}</legend>
      <ul className="flex flex-col gap-2" data-testid="rollback-list">
        {older.map((version) => (
          <li
            key={version.version}
            className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border border-line px-3 py-2 text-sm"
            data-testid="rollback-row"
            data-version={version.version}
          >
            <span className="font-semibold text-fg">
              {t("designer.versionLabel", { n: version.version })}
            </span>
            <VersionStatusBadge status={version.status} />
            <ModeBadge mode={version.mode} />
            <Button
              onClick={() => void showDiff(version)}
              disabled={busy}
              data-testid={`rollback-select-${version.version}`}
            >
              {t("designer.rollback")}
            </Button>
          </li>
        ))}
      </ul>
      {selected ? (
        <Card>
          <h4 className="mb-2 text-sm font-semibold text-fg">{t("designer.rollbackConfirm")}</h4>
          <p className="mb-2 text-xs text-muted">
            {t("designer.versionLabel", { n: selected.version })} &rarr; {t("designer.currentVersion")} (
            {connector.latest_version})
          </p>
          {diff !== null && diff.length > 0 ? (
            <div className="mb-3 overflow-x-auto" tabIndex={0} role="region" aria-label={t("designer.diff")}>
              <table
                className="w-full min-w-[20rem] border-collapse text-left text-xs"
                data-testid="rollback-diff"
              >
                <caption className="sr-only">{t("designer.diff")}</caption>
                <thead>
                  <tr className="border-b border-line text-muted">
                    <th className="py-1 pr-2 font-medium">Pointer</th>
                    <th className="py-1 pr-2 font-medium">Change</th>
                    <th className="py-1 pr-2 font-medium">Before</th>
                    <th className="py-1 font-medium">After</th>
                  </tr>
                </thead>
                <tbody>
                  {diff.map((change) => (
                    <tr key={change.pointer} className="border-b border-line" data-testid="rollback-diff-row">
                      <td className="py-1 pr-2 font-mono text-muted">{change.pointer}</td>
                      <td className="py-1 pr-2">
                        <Badge
                          tone={
                            change.kind === "removed" ? "warn" : change.kind === "added" ? "info" : "neutral"
                          }
                        >
                          {change.kind}
                        </Badge>
                      </td>
                      <td className="py-1 pr-2 font-mono break-all text-muted">{change.before ?? ""}</td>
                      <td className="py-1 font-mono break-all text-fg">{change.after ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : diff !== null ? (
            <p className="mb-3 text-xs text-muted">{t("designer.diffEmpty")}</p>
          ) : null}
          <ErrorNotice error={failure} testId="rollback-error" />
          {done ? (
            <Notice tone="ok" testId="rollback-done">
              {t("designer.versionLabel", { n: connector.latest_version })}
            </Notice>
          ) : (
            <div className="flex gap-2">
              <Button
                variant="primary"
                busy={busy}
                onClick={() => void restore()}
                data-testid="rollback-confirm"
              >
                {t("designer.rollback")}
              </Button>
              <Button onClick={() => setSelected(null)} disabled={busy}>
                {t("common.cancel") as string}
              </Button>
            </div>
          )}
        </Card>
      ) : null}
    </fieldset>
  );
}
