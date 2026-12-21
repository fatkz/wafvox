"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { StateBadge } from "@/components/kit";
import { useReauth } from "@/components/reauth";
import { useToast } from "@/components/toast";
import { Button, Dialog, ErrorNotice, Fact, Facts, Notice, TextField } from "@/components/ui";
import { ResourceView, useResource } from "@/components/workspace/context";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import { ADDRESS_REFUSALS } from "@/lib/api/provider";
import type { ConnectionKind, ProviderConnection, ProviderConnectionUpdate } from "@/lib/api/provider";

type Editing = { kind: ConnectionKind; mode: "endpoint" | "key" } | null;

export const SECRET_INPUT = {
  type: "password",
  autoComplete: "new-password",
  autoCorrect: "off",
  autoCapitalize: "off",
  spellCheck: false,
  "data-1p-ignore": "true",
  "data-lpignore": "true",
  "data-bwignore": "true",
  "data-form-type": "other",
} as const;

function refusalOf(error: unknown): string {
  if (!isApiError(error)) {
    return "";
  }
  const refusal = error.extras.refusal ?? "";
  return (ADDRESS_REFUSALS as readonly string[]).includes(refusal) ? refusal : "";
}

function ChangeError(props: { error: unknown; testId: string }) {
  const { label } = useApp();
  const refusal = refusalOf(props.error);
  return (
    <ErrorNotice error={props.error} testId={props.testId}>
      {refusal === "" ? null : <p data-testid="ai-connection-refusal">{label("aiRefusal", refusal)}</p>}
    </ErrorNotice>
  );
}

function KeyForm(props: {
  connection: ProviderConnection;
  save: (body: ProviderConnectionUpdate) => Promise<void>;
  onCancel: () => void;
}) {
  const { t } = useApp();
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await props.save({ api_key: key.trim() });
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4" data-testid="ai-key-form">
      <p className="text-sm text-muted">{t("ai.connection.keyLead")}</p>
      <ChangeError error={error} testId="ai-key-error" />
      <TextField
        label={t("ai.connection.key")}
        hint={t("ai.connection.keyHint")}
        {...SECRET_INPUT}
        required
        autoFocus
        maxLength={512}
        value={key}
        onChange={(event) => setKey(event.target.value)}
        testId="ai-key-input"
      />
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={props.onCancel}>{t("common.cancel")}</Button>
        <Button
          type="submit"
          variant="primary"
          busy={busy}
          disabled={key.trim() === ""}
          data-testid="ai-key-save"
        >
          {t(props.connection.key_stored ? "ai.connection.replaceKey" : "ai.connection.setKey")}
        </Button>
      </div>
    </form>
  );
}

function EndpointForm(props: {
  connection: ProviderConnection;
  save: (body: ProviderConnectionUpdate) => Promise<void>;
  onCancel: () => void;
}) {
  const { t } = useApp();
  const { connection } = props;
  const [form, setForm] = useState({
    address: connection.address,
    decision_model: connection.decision_model,
    draft_model: connection.draft_model,
    input_price: connection.configured ? connection.input_price : "0",
    output_price: connection.configured ? connection.output_price : "0",
    api_key: "",
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const set = (patch: Partial<typeof form>) => setForm((current) => ({ ...current, ...patch }));

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    const body: ProviderConnectionUpdate = {
      address: form.address.trim(),
      decision_model: form.decision_model.trim(),
      draft_model: form.draft_model.trim(),
      input_price: form.input_price.trim(),
      output_price: form.output_price.trim(),
    };
    if (form.api_key.trim() !== "") {
      body.api_key = form.api_key.trim();
    }
    try {
      await props.save(body);
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4" data-testid="ai-endpoint-form">
      <p className="text-sm text-muted">{t("ai.connection.endpointLead")}</p>
      <ChangeError error={error} testId="ai-endpoint-error" />
      <TextField
        label={t("ai.connection.address")}
        hint={t("ai.connection.addressHint")}
        type="url"
        inputMode="url"
        autoComplete="off"
        spellCheck={false}
        required
        autoFocus
        maxLength={512}
        placeholder="https://"
        value={form.address}
        onChange={(event) => set({ address: event.target.value })}
        testId="ai-endpoint-address"
      />
      <div className="grid gap-4 sm:grid-cols-2">
        <TextField
          label={t("ai.connection.decisionModel")}
          hint={t("ai.connection.decisionModelHint")}
          autoComplete="off"
          spellCheck={false}
          required
          maxLength={100}
          value={form.decision_model}
          onChange={(event) => set({ decision_model: event.target.value })}
          testId="ai-endpoint-decision-model"
        />
        <TextField
          label={t("ai.connection.draftModel")}
          hint={t("ai.connection.draftModelHint")}
          autoComplete="off"
          spellCheck={false}
          optional
          maxLength={100}
          value={form.draft_model}
          onChange={(event) => set({ draft_model: event.target.value })}
          testId="ai-endpoint-draft-model"
        />
        <TextField
          label={t("ai.connection.inputPrice")}
          hint={t("ai.connection.priceHint")}
          inputMode="decimal"
          maxLength={16}
          value={form.input_price}
          onChange={(event) => set({ input_price: event.target.value })}
          testId="ai-endpoint-input-price"
        />
        <TextField
          label={t("ai.connection.outputPrice")}
          inputMode="decimal"
          maxLength={16}
          value={form.output_price}
          onChange={(event) => set({ output_price: event.target.value })}
          testId="ai-endpoint-output-price"
        />
      </div>
      <TextField
        label={t("ai.connection.key")}
        hint={t(connection.key_stored ? "ai.connection.keyKeepHint" : "ai.connection.keyOptionalHint")}
        {...SECRET_INPUT}
        optional
        maxLength={512}
        value={form.api_key}
        onChange={(event) => set({ api_key: event.target.value })}
        testId="ai-endpoint-key"
      />
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={props.onCancel}>{t("common.cancel")}</Button>
        <Button
          type="submit"
          variant="primary"
          busy={busy}
          disabled={form.address.trim() === "" || form.decision_model.trim() === ""}
          data-testid="ai-endpoint-save"
        >
          {t("common.save")}
        </Button>
      </div>
    </form>
  );
}

function ConnectionBlock(props: {
  connection: ProviderConnection;
  editable: boolean;
  busy: boolean;
  onEdit: (mode: "endpoint" | "key") => void;
  onRemoveKey: () => void;
  onRemove: () => void;
}) {
  const { t, time, label } = useApp();
  const { connection, editable } = props;
  const custom = connection.kind === "openai_compatible";
  const panel = connection.source === "panel";
  return (
    <section
      className="flex flex-col gap-3 rounded-lg border border-line p-4"
      aria-label={label("aiProvider", connection.kind)}
      data-testid={`ai-connection-${connection.kind}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold text-fg">{label("aiProvider", connection.kind)}</h3>
        {connection.active ? (
          <StateBadge state="allow" testId={`ai-connection-active-${connection.kind}`}>
            {t("ai.connection.active")}
          </StateBadge>
        ) : null}
      </div>
      <p className="max-w-3xl text-xs text-muted">
        {t(custom ? "ai.connection.customLead" : "ai.connection.celerisLead")}
      </p>
      <Facts>
        <Fact label={t("ai.connection.source")} testId={`ai-connection-source-${connection.kind}`}>
          {label("aiSource", connection.source)}
        </Fact>
        <Fact label={t("ai.connection.address")} testId={`ai-connection-address-${connection.kind}`}>
          {connection.address === "" ? (
            t("common.none")
          ) : (
            <code className="text-xs">{connection.address}</code>
          )}
        </Fact>
        <Fact label={t("ai.connection.decisionModel")}>
          {connection.decision_model === "" ? (
            t("common.none")
          ) : (
            <code className="text-xs">{connection.decision_model}</code>
          )}
        </Fact>
        <Fact label={t("ai.connection.draftModel")}>
          {connection.draft_model === "" ? (
            t("common.none")
          ) : (
            <code className="text-xs">{connection.draft_model}</code>
          )}
        </Fact>
        {custom && connection.configured ? (
          <Fact label={t("ai.connection.prices")}>
            <span className="tabular">{`${connection.input_price} / ${connection.output_price}`}</span>
          </Fact>
        ) : null}
        <Fact label={t("ai.connection.keyState")} testId={`ai-connection-key-${connection.kind}`}>
          {connection.key_stored ? (
            <span className="flex flex-col">
              <span>{t("ai.connection.keyStored")}</span>
              <span className="tabular text-xs text-muted">
                {t("ai.connection.keyChanged", { at: time(connection.key_updated_at) })}
              </span>
            </span>
          ) : (
            t(
              connection.source === "installation"
                ? "ai.connection.keyFromInstallation"
                : "ai.connection.keyAbsent",
            )
          )}
        </Fact>
      </Facts>
      {editable ? (
        <div className="flex flex-wrap gap-2">
          {custom ? (
            <Button onClick={() => props.onEdit("endpoint")} data-testid="ai-endpoint-edit">
              {t(connection.configured ? "ai.connection.editEndpoint" : "ai.connection.setEndpoint")}
            </Button>
          ) : null}
          {custom && !connection.configured ? null : (
            <Button onClick={() => props.onEdit("key")} data-testid={`ai-key-edit-${connection.kind}`}>
              {t(connection.key_stored ? "ai.connection.replaceKey" : "ai.connection.setKey")}
            </Button>
          )}
          {connection.key_stored ? (
            <Button
              variant="ghost"
              busy={props.busy}
              onClick={props.onRemoveKey}
              data-testid={`ai-key-remove-${connection.kind}`}
            >
              {t("ai.connection.removeKey")}
            </Button>
          ) : null}
          {custom && panel ? (
            <Button
              variant="ghost"
              busy={props.busy}
              onClick={props.onRemove}
              data-testid="ai-endpoint-remove"
            >
              {t("ai.connection.remove")}
            </Button>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}

export function ProviderConnections(props: { orgId: string | null; onChanged: () => void }) {
  const { t, label } = useApp();
  const toast = useToast();
  const { guard, dialog } = useReauth();
  const state = useResource(props.orgId === null ? null : `ai-connections:${props.orgId}`, (signal) =>
    api.ai.connections(signal),
  );
  const [editing, setEditing] = useState<Editing>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);

  function done(message: string) {
    setEditing(null);
    toast("ok", message);
    state.reload();
    props.onChanged();
  }

  async function save(kind: ConnectionKind, body: ProviderConnectionUpdate) {
    await guard(() => api.ai.saveConnection(kind, body));
    done(t("ai.connection.saved"));
  }

  async function remove(action: () => Promise<unknown>, message: string) {
    setBusy(true);
    setError(undefined);
    try {
      await guard(action);
      done(message);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-4" data-testid="ai-connections">
      <p className="max-w-3xl text-sm text-muted">{t("ai.connection.lead")}</p>
      <ResourceView state={state} rows={4}>
        {(data) => {
          const items = data.items ?? [];
          const current = editing === null ? undefined : items.find((item) => item.kind === editing.kind);
          return (
            <>
              {data.allowed === false ? (
                <Notice tone="warn" testId="ai-connections-forbidden">
                  {t("ai.connection.forbidden")}
                </Notice>
              ) : data.editable ? null : (
                <Notice tone="info" title={t("ai.readOnlyTitle")} testId="ai-connections-read-only">
                  {t("ai.connection.readOnlyLead")}
                </Notice>
              )}
              <ChangeError error={error} testId="ai-connection-error" />
              {items.map((item) => (
                <ConnectionBlock
                  key={item.kind}
                  connection={item}
                  editable={data.editable}
                  busy={busy}
                  onEdit={(mode) => setEditing({ kind: item.kind, mode })}
                  onRemoveKey={() =>
                    void remove(() => api.ai.removeConnectionKey(item.kind), t("ai.connection.keyRemoved"))
                  }
                  onRemove={() =>
                    void remove(() => api.ai.removeConnection(item.kind), t("ai.connection.removed"))
                  }
                />
              ))}
              <Dialog
                open={current !== undefined}
                title={
                  current === undefined
                    ? ""
                    : t(editing?.mode === "key" ? "ai.connection.keyTitle" : "ai.connection.endpointTitle", {
                        provider: label("aiProvider", current.kind),
                      })
                }
                onClose={() => setEditing(null)}
                testId="ai-connection-dialog"
              >
                {current === undefined ? null : editing?.mode === "key" ? (
                  <KeyForm
                    connection={current}
                    save={(body) => save(current.kind, body)}
                    onCancel={() => setEditing(null)}
                  />
                ) : (
                  <EndpointForm
                    connection={current}
                    save={(body) => save(current.kind, body)}
                    onCancel={() => setEditing(null)}
                  />
                )}
              </Dialog>
            </>
          );
        }}
      </ResourceView>
      {dialog}
    </div>
  );
}
