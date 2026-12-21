"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { useLoad } from "@/components/hooks";
import { ErrorState, LoadingState } from "@/components/kit";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import { Button, Card, Dialog, ErrorNotice, Notice, SelectField } from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { PolicyVersion, PromotePreview, PromoteRouteChange } from "@/lib/api/types";
import { can } from "@/lib/permissions";

function RouteList(props: { title: string; items: PromoteRouteChange[]; testId: string }) {
  const { t } = useApp();
  if (props.items.length === 0) {
    return null;
  }
  return (
    <div className="flex flex-col gap-1" data-testid={props.testId}>
      <h3 className="text-xs font-medium text-muted">{props.title}</h3>
      <ul className="flex flex-col gap-1">
        {props.items.map((item) => (
          <li
            key={item.id}
            className="flex flex-wrap items-baseline gap-2 text-sm text-fg"
            data-route={item.id}
          >
            <code className="font-mono text-xs">{item.id}</code>
            <span className="text-muted">
              {item.method} {item.path}
            </span>
            {item.changes && item.changes.length > 0 ? (
              <span className="text-xs text-muted">
                {t("promote.changes", { fields: item.changes.join(", ") })}
              </span>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Diff(props: { preview: PromotePreview }) {
  const { t, number, label } = useApp();
  const { diff } = props.preview;
  const empty =
    diff.added.length === 0 &&
    diff.changed.length === 0 &&
    diff.removed.length === 0 &&
    diff.settings.length === 0;
  if (empty) {
    return (
      <Notice tone="info" testId="promote-empty">
        {t("promote.empty")}
      </Notice>
    );
  }
  return (
    <div className="flex flex-col gap-3" data-testid="promote-diff">
      <RouteList title={t("promote.added")} items={diff.added} testId="promote-added" />
      <RouteList title={t("promote.changed")} items={diff.changed} testId="promote-changed" />
      <RouteList title={t("promote.removed")} items={diff.removed} testId="promote-removed" />
      {diff.settings.length > 0 ? (
        <div className="flex flex-col gap-1" data-testid="promote-settings">
          <h3 className="text-xs font-medium text-muted">{t("promote.settings")}</h3>
          <ul className="flex flex-col gap-1">
            {diff.settings.map((item) => (
              <li key={item.name} className="text-sm text-fg" data-setting={item.name}>
                {label("promote.setting", item.name)}:{" "}
                {t("promote.settingChange", { from: item.from, to: item.to })}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {diff.unchanged > 0 ? (
        <p className="text-xs text-muted">{t("promote.unchanged", { count: number(diff.unchanged) })}</p>
      ) : null}
    </div>
  );
}

function PromoteForm(props: { site: string; hostname: string; onDone: (hostname: string | null) => void }) {
  const { t } = useApp();
  const choices = useLoad(
    `promote:${props.site}`,
    async (signal) => {
      const [targets, versions] = await Promise.all([
        api.policy.promoteTargets(props.site, signal),
        api.policy.versions(props.site, signal),
      ]);
      return { targets, versions };
    },
    0,
  );
  const [source, setSource] = useState("draft");
  const [target, setTarget] = useState("");
  const [preview, setPreview] = useState<PromotePreview | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  if (choices.error !== undefined && choices.data === undefined) {
    return <ErrorState error={choices.error} onRetry={choices.reload} />;
  }
  if (choices.data === undefined) {
    return <LoadingState rows={2} />;
  }
  const targets = choices.data.targets;
  const versions: PolicyVersion[] = choices.data.versions;
  const chosen = target || targets[0]?.site_id || "";
  const picked = targets.find((item) => item.site_id === chosen);

  async function call(apply: boolean) {
    setBusy(apply ? "apply" : "preview");
    setError(undefined);
    try {
      const result = await api.policy.promote(props.site, {
        source: source === "draft" ? undefined : source,
        target_site_id: chosen,
        apply,
        revision: apply ? preview?.target.revision : undefined,
      });
      if (apply) {
        props.onDone(result.target.hostname);
        return;
      }
      setPreview(result);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }

  if (targets.length === 0) {
    return (
      <div className="flex flex-col gap-3">
        <Notice tone="info" testId="promote-no-targets">
          {t("promote.noTargets")}
        </Notice>
        <div>
          <Button onClick={() => props.onDone(null)} data-testid="promote-cancel">
            {t("promote.cancel")}
          </Button>
        </div>
      </div>
    );
  }
  const diff = preview?.diff;
  const changes =
    diff !== undefined &&
    diff.added.length + diff.changed.length + diff.removed.length + diff.settings.length > 0;
  return (
    <form
      noValidate
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        void call(false);
      }}
      data-testid="promote-form"
    >
      <SelectField
        label={t("promote.source")}
        value={source}
        onChange={(event) => {
          setSource(event.target.value);
          setPreview(null);
        }}
        testId="promote-source"
      >
        <option value="draft">{t("promote.sourceDraft")}</option>
        {versions.map((version) => (
          <option key={version.id} value={version.id}>
            {version.label}
          </option>
        ))}
      </SelectField>
      <SelectField
        label={t("promote.target")}
        value={chosen}
        onChange={(event) => {
          setTarget(event.target.value);
          setPreview(null);
        }}
        testId="promote-target"
      >
        {targets.map((item) => (
          <option key={item.site_id} value={item.site_id}>
            {t("promote.targetOption", {
              project: item.project_name,
              environment: item.environment_name,
              kind: item.environment_kind,
              hostname: item.hostname,
            })}
          </option>
        ))}
      </SelectField>
      {picked && picked.hostname !== props.hostname ? (
        <Notice tone="warn" testId="promote-other-host">
          {t("promote.otherHost", { hostname: picked.hostname })}
        </Notice>
      ) : null}
      <ErrorNotice error={error} testId="promote-error" />
      {preview ? <Diff preview={preview} /> : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" busy={busy === "preview"} disabled={busy !== ""} data-testid="promote-preview">
          {t("promote.preview")}
        </Button>
        <Button
          variant="primary"
          busy={busy === "apply"}
          disabled={!changes || busy !== ""}
          onClick={() => void call(true)}
          data-testid="promote-apply"
        >
          {t("promote.apply")}
        </Button>
        <Button onClick={() => props.onDone(null)} data-testid="promote-cancel">
          {t("promote.cancel")}
        </Button>
      </div>
    </form>
  );
}

export function Promote(props: { site: string }) {
  const { t } = useApp();
  const { org, site } = useSession();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  if (!can(org, "policy.write")) {
    return null;
  }
  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-3" data-testid="promote">
        <div>
          <h2 className="text-sm font-semibold text-fg">{t("promote.title")}</h2>
          <p className="text-xs text-muted">{t("promote.lead")}</p>
        </div>
        <Button onClick={() => setOpen(true)} data-testid="promote-open">
          {t("promote.open")}
        </Button>
      </div>
      <Dialog open={open} title={t("promote.dialog")} onClose={() => setOpen(false)} testId="promote-dialog">
        {open ? (
          <PromoteForm
            site={props.site}
            hostname={site?.site.hostname ?? ""}
            onDone={(hostname) => {
              setOpen(false);
              if (hostname !== null) {
                toast("ok", t("promote.done", { hostname }));
              }
            }}
          />
        ) : null}
      </Dialog>
    </Card>
  );
}
