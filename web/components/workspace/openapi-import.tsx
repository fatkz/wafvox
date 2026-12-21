"use client";

import { useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { useApp } from "@/components/app";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import { Button, Dialog, ErrorNotice, Fact, Facts, Notice, SelectField } from "@/components/ui";
import { TextAreaField, TextField } from "@/components/ui";
import { api } from "@/lib/api/browser";
import type { OpenApiImport, OpenApiIssue, PolicyDraft } from "@/lib/api/types";
import { can } from "@/lib/permissions";

const MAX_DOCUMENT = 1 << 20;

type Mode = "observe" | "enforce";

function IssueRows(props: { issues: OpenApiIssue[]; testId: string }) {
  const { label } = useApp();
  return (
    <ul className="flex max-h-48 flex-col gap-1.5 overflow-auto" data-testid={props.testId}>
      {props.issues.map((issue, index) => (
        <li key={`${issue.pointer}-${issue.code}-${index}`} className="text-sm" data-code={issue.code}>
          <span className="text-fg">{label("openapi.issue", issue.code)}</span>
          <code className="ml-2 font-mono text-xs break-all text-muted">{issue.pointer || "/"}</code>
        </li>
      ))}
    </ul>
  );
}

function ImportDialog(props: {
  site: string;
  draft: PolicyDraft;
  onClose: () => void;
  onChanged: () => void;
}) {
  const { t, label } = useApp();
  const { org } = useSession();
  const toast = useToast();
  const writable = can(org, "policy.write");
  const [document, setDocument] = useState("");
  const [mode, setMode] = useState<Mode>("observe");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const [preview, setPreview] = useState<OpenApiImport | null>(null);

  function change(next: string) {
    setDocument(next);
    setPreview(null);
    setNotice("");
  }

  async function pick(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    if (file.size > MAX_DOCUMENT) {
      change("");
      setNotice(t("openapi.tooLarge"));
      return;
    }
    change(await file.text());
  }

  function valid(): boolean {
    if (document.trim() === "") {
      setNotice(t("openapi.empty"));
      return false;
    }
    if (new TextEncoder().encode(document).length > MAX_DOCUMENT) {
      setNotice(t("openapi.tooLarge"));
      return false;
    }
    return true;
  }

  async function run(step: "preview" | "apply") {
    if (!valid()) {
      return;
    }
    setBusy(step);
    setError(undefined);
    try {
      if (step === "preview") {
        setPreview(await api.policy.importOpenApi(props.site, { document, mode, apply: false }));
        return;
      }
      const done = await api.policy.importOpenApi(props.site, {
        document,
        mode,
        apply: true,
        revision: props.draft.revision,
      });
      if (done.applied) {
        toast("ok", t("openapi.applied", { n: done.added?.length ?? 0 }));
        props.onChanged();
        props.onClose();
        return;
      }
      setPreview(done);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    void run("preview");
  }

  const routes = preview?.routes ?? [];
  const conflicts = preview?.conflicts ?? [];
  const unsupported = preview?.unsupported ?? [];

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4" data-testid="openapi-form">
      <p className="text-sm text-muted">{t("openapi.importLead")}</p>
      <TextField
        type="file"
        label={t("openapi.file")}
        accept=".json,.yaml,.yml,application/json,application/yaml"
        onChange={(event) => void pick(event)}
        testId="openapi-file"
      />
      <TextAreaField
        label={t("openapi.paste")}
        value={document}
        rows={6}
        spellCheck={false}
        className="font-mono text-xs"
        onChange={(event) => change(event.target.value)}
        testId="openapi-document"
      />
      <SelectField
        label={t("openapi.mode")}
        hint={t("openapi.modeHint")}
        value={mode}
        onChange={(event) => {
          setMode(event.target.value === "enforce" ? "enforce" : "observe");
          setPreview(null);
        }}
        testId="openapi-mode"
      >
        <option value="observe">{label("routeMode", "observe")}</option>
        <option value="enforce">{label("routeMode", "enforce")}</option>
      </SelectField>
      {notice ? (
        <Notice tone="warn" live="alert" testId="openapi-notice">
          {notice}
        </Notice>
      ) : null}
      <ErrorNotice error={error} testId="openapi-error" />
      {preview ? (
        <div className="flex flex-col gap-3" data-testid="openapi-preview">
          <Facts>
            <Fact label={t("openapi.source")} testId="openapi-source">
              {preview.format === "swagger"
                ? t("openapi.swagger", { version: preview.format_version })
                : t("openapi.openapi", { version: preview.format_version })}
            </Fact>
            <Fact label={t("openapi.documentTitle")}>{preview.title || t("common.none")}</Fact>
          </Facts>
          <section className="flex flex-col gap-1.5">
            <h3 className="text-sm font-semibold">{t("openapi.toAdd", { n: routes.length })}</h3>
            {routes.length === 0 ? (
              <p className="text-sm text-muted">{t("openapi.noRoutes")}</p>
            ) : (
              <ul className="flex max-h-48 flex-col gap-1 overflow-auto" data-testid="openapi-routes">
                {routes.map((route) => (
                  <li key={route.id} className="flex flex-wrap gap-2 font-mono text-xs" data-route={route.id}>
                    <span className="font-semibold">{route.method}</span>
                    <span className="break-all">{route.path}</span>
                    <span className="text-muted">{route.id}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
          {conflicts.length > 0 ? (
            <section className="flex flex-col gap-1.5">
              <h3 className="text-sm font-semibold">{t("openapi.conflicts", { n: conflicts.length })}</h3>
              <IssueRows issues={conflicts} testId="openapi-conflicts" />
            </section>
          ) : null}
          {unsupported.length > 0 ? (
            <section className="flex flex-col gap-1.5">
              <h3 className="text-sm font-semibold">{t("openapi.warnings", { n: unsupported.length })}</h3>
              <IssueRows issues={unsupported} testId="openapi-warnings" />
            </section>
          ) : null}
          {preview.truncated ? (
            <Notice tone="warn" testId="openapi-truncated">
              {t("openapi.truncated")}
            </Notice>
          ) : null}
          {writable ? null : (
            <Notice tone="info" testId="openapi-readonly">
              {t("openapi.readOnly")}
            </Notice>
          )}
        </div>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={props.onClose}>{t("common.cancel")}</Button>
        <Button type="submit" busy={busy === "preview"} data-testid="openapi-preview-submit">
          {t("openapi.preview")}
        </Button>
        {preview && writable && routes.length > 0 ? (
          <Button
            variant="primary"
            busy={busy === "apply"}
            onClick={() => void run("apply")}
            data-testid="openapi-apply"
          >
            {t("openapi.apply", { n: routes.length })}
          </Button>
        ) : null}
      </div>
    </form>
  );
}

export function OpenApiTools(props: { site: string; draft: PolicyDraft; onChanged: () => void }) {
  const { t } = useApp();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);

  async function download() {
    setBusy(true);
    setError(undefined);
    try {
      const document = await api.policy.exportOpenApi(props.site);
      const blob = new Blob([`${JSON.stringify(document, null, 2)}\n`], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = window.document.createElement("a");
      anchor.href = url;
      anchor.download = `draft-${props.draft.revision}.openapi.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      toast("ok", t("openapi.exported"));
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-2" data-testid="openapi-tools">
      <div className="flex flex-wrap gap-2">
        <Button onClick={() => setOpen(true)} data-testid="openapi-import-open">
          {t("openapi.import")}
        </Button>
        <Button busy={busy} onClick={() => void download()} data-testid="openapi-export">
          {t("openapi.export")}
        </Button>
      </div>
      <ErrorNotice error={error} testId="openapi-export-error" />
      <Dialog open={open} title={t("openapi.import")} onClose={() => setOpen(false)} testId="openapi-dialog">
        <ImportDialog
          site={props.site}
          draft={props.draft}
          onClose={() => setOpen(false)}
          onChanged={props.onChanged}
        />
      </Dialog>
    </div>
  );
}
