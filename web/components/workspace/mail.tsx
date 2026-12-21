"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { useReauth } from "@/components/reauth";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  Dialog,
  ErrorNotice,
  Fact,
  Facts,
  FieldRow,
  Notice,
  SelectField,
  TextField,
} from "@/components/ui";
import { SECRET_INPUT } from "@/components/workspace/ai-connection";
import { ResourceView, useResource } from "@/components/workspace/context";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import type { MailSettings } from "@/lib/api/types";
import { MAIL_SECURITY, mailChange, mailForm, mailStatus } from "@/lib/views/mail";
import type { MailField, MailForm as MailValues } from "@/lib/views/mail";

type TestOutcome = { state: "sent" } | { state: "failed"; error: unknown } | null;

function MailStatusView(props: { current: MailSettings }) {
  const { t, time, label, number } = useApp();
  const status = mailStatus(props.current);
  if (status.state === "unconfigured") {
    return (
      <Notice tone="info" title={t("mail.unconfiguredTitle")} testId="mail-status">
        {t("mail.unconfiguredLead")}
      </Notice>
    );
  }
  return (
    <div data-testid="mail-status">
      <Facts>
        <Fact label={t("mail.lastDelivery")} testId="mail-last">
          {status.state === "idle"
            ? t("mail.lastNone")
            : status.state === "sent"
              ? t("mail.lastSent", { at: time(status.at) })
              : t("mail.lastFailed", { at: time(status.at), reason: label("mail.failure", status.code) })}
        </Fact>
        <Fact label={t("mail.queued")} testId="mail-queued">
          <span className="tabular">{number(status.queued)}</span>
        </Fact>
      </Facts>
    </div>
  );
}

function TestResult(props: { outcome: TestOutcome; email: string }) {
  const { t, label } = useApp();
  const { outcome } = props;
  if (outcome === null) {
    return null;
  }
  if (outcome.state === "sent") {
    return (
      <Notice tone="ok" live="status" testId="mail-test-sent">
        {t("mail.testSent", { email: props.email })}
      </Notice>
    );
  }
  if (isApiError(outcome.error, "MAIL_SEND_FAILED")) {
    return (
      <Notice tone="bad" live="alert" title={t("error.MAIL_SEND_FAILED")} testId="mail-test-error">
        {outcome.error.detail === "" ? null : label("mail.failure", outcome.error.detail)}
      </Notice>
    );
  }
  return <ErrorNotice error={outcome.error} testId="mail-test-error" />;
}

function MailEditor(props: { current: MailSettings; onChanged: () => void; onTested: () => void }) {
  const { t } = useApp();
  const { view } = useSession();
  const toast = useToast();
  const { guard, dialog } = useReauth();
  const { current } = props;
  const [form, setForm] = useState<MailValues>(() => mailForm(current));
  const [checked, setChecked] = useState(false);
  const [busy, setBusy] = useState<"" | "save" | "test" | "remove">("");
  const [error, setError] = useState<unknown>(undefined);
  const [outcome, setOutcome] = useState<TestOutcome>(null);
  const [removing, setRemoving] = useState(false);
  const [removeError, setRemoveError] = useState<unknown>(undefined);
  const change = mailChange(current, form);
  const set = (patch: Partial<MailValues>) => setForm((value) => ({ ...value, ...patch }));
  const problem = (field: MailField): string | undefined => {
    const kind = checked ? change.problems[field] : undefined;
    if (kind === undefined) {
      return undefined;
    }
    return t(kind === "required" ? "mail.problem.required" : `mail.problem.${field}`);
  };

  async function submit(event: FormEvent) {
    event.preventDefault();
    setChecked(true);
    const body = change.body;
    if (body === null || !change.changed) {
      return;
    }
    setBusy("save");
    setError(undefined);
    try {
      await guard(() => api.mail.save(body));
      toast("ok", t("mail.saved"));
      props.onChanged();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }

  async function sendTest() {
    setBusy("test");
    setOutcome(null);
    try {
      await api.mail.test();
      setOutcome({ state: "sent" });
    } catch (failure) {
      setOutcome({ state: "failed", error: failure });
    } finally {
      setBusy("");
      props.onTested();
    }
  }

  async function remove() {
    setBusy("remove");
    setRemoveError(undefined);
    try {
      await guard(() => api.mail.remove());
      setRemoving(false);
      toast("ok", t("mail.removed"));
      props.onChanged();
    } catch (failure) {
      setRemoveError(failure);
    } finally {
      setBusy("");
    }
  }

  return (
    <>
      <MailStatusView current={current} />
      <form onSubmit={submit} noValidate className="flex flex-col gap-4" data-testid="mail-form">
        <ErrorNotice error={error} testId="mail-error" />
        <FieldRow gap="wide" className="md:grid-cols-3">
          <TextField
            label={t("mail.host")}
            hint={t("mail.hostHint")}
            error={problem("host")}
            autoComplete="off"
            spellCheck={false}
            required
            maxLength={253}
            value={form.host}
            onChange={(event) => set({ host: event.target.value })}
            testId="mail-host"
          />
          <TextField
            label={t("mail.port")}
            hint={t("mail.portHint")}
            error={problem("port")}
            inputMode="numeric"
            autoComplete="off"
            required
            maxLength={5}
            value={form.port}
            onChange={(event) => set({ port: event.target.value })}
            testId="mail-port"
          />
          <SelectField
            label={t("mail.security")}
            hint={t(form.security === "none" ? "mail.noneHint" : "mail.tlsHint")}
            error={problem("security")}
            value={form.security}
            onChange={(event) => set({ security: event.target.value })}
            testId="mail-security"
          >
            {MAIL_SECURITY.map((value) => (
              <option key={value} value={value}>
                {t(`mail.securityOption.${value}`)}
              </option>
            ))}
          </SelectField>
        </FieldRow>
        <FieldRow gap="wide" className="md:grid-cols-2">
          <TextField
            label={t("mail.username")}
            error={problem("username")}
            optional
            autoComplete="off"
            autoCorrect="off"
            autoCapitalize="off"
            spellCheck={false}
            maxLength={254}
            value={form.username}
            onChange={(event) => set({ username: event.target.value })}
            testId="mail-username"
          />
          {form.passwordMode === "set" ? (
            <div className="flex flex-col gap-2">
              <TextField
                label={t("mail.password")}
                hint={t(current.password_set ? "mail.passwordKeepHint" : "mail.passwordHint")}
                error={problem("password")}
                {...SECRET_INPUT}
                optional
                maxLength={512}
                value={form.password}
                onChange={(event) => set({ password: event.target.value })}
                testId="mail-password"
              />
              {current.password_set ? (
                <div>
                  <Button
                    variant="ghost"
                    onClick={() => set({ passwordMode: "keep", password: "" })}
                    data-testid="mail-password-keep"
                  >
                    {t("mail.passwordKeep")}
                  </Button>
                </div>
              ) : null}
            </div>
          ) : (
            <div className="flex flex-col gap-2">
              <Facts>
                <Fact label={t("mail.password")} testId="mail-password-state">
                  {t(form.passwordMode === "keep" ? "mail.passwordStored" : "mail.passwordRemoving")}
                </Fact>
              </Facts>
              <div className="flex flex-wrap gap-2">
                {form.passwordMode === "keep" ? (
                  <>
                    <Button
                      onClick={() => set({ passwordMode: "set", password: "" })}
                      data-testid="mail-password-replace"
                    >
                      {t("mail.passwordReplace")}
                    </Button>
                    <Button
                      variant="ghost"
                      onClick={() => set({ passwordMode: "remove", password: "" })}
                      data-testid="mail-password-remove"
                    >
                      {t("mail.passwordRemove")}
                    </Button>
                  </>
                ) : (
                  <Button
                    variant="ghost"
                    onClick={() => set({ passwordMode: "keep", password: "" })}
                    data-testid="mail-password-keep"
                  >
                    {t("mail.passwordKeep")}
                  </Button>
                )}
              </div>
            </div>
          )}
        </FieldRow>
        <FieldRow gap="wide" className="md:grid-cols-2">
          <TextField
            label={t("mail.fromAddress")}
            error={problem("from_address")}
            type="email"
            inputMode="email"
            autoComplete="off"
            spellCheck={false}
            required
            maxLength={254}
            placeholder="waf@example.com"
            value={form.from_address}
            onChange={(event) => set({ from_address: event.target.value })}
            testId="mail-from-address"
          />
          <TextField
            label={t("mail.fromName")}
            error={problem("from_name")}
            optional
            autoComplete="off"
            maxLength={100}
            value={form.from_name}
            onChange={(event) => set({ from_name: event.target.value })}
            testId="mail-from-name"
          />
        </FieldRow>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="submit"
            variant="primary"
            busy={busy === "save"}
            disabled={!change.changed}
            data-testid="mail-save"
          >
            {t("common.save")}
          </Button>
          {current.configured ? (
            <>
              <Button busy={busy === "test"} onClick={() => void sendTest()} data-testid="mail-test">
                {t("mail.test")}
              </Button>
              <Button variant="ghost" onClick={() => setRemoving(true)} data-testid="mail-remove">
                {t("mail.remove")}
              </Button>
            </>
          ) : null}
        </div>
        {current.configured ? (
          <p className="text-xs text-muted">{t("mail.testHint", { email: view.user.email })}</p>
        ) : null}
        <TestResult outcome={outcome} email={view.user.email} />
      </form>
      <Dialog
        open={removing}
        title={t("mail.removeTitle")}
        onClose={() => setRemoving(false)}
        testId="mail-remove-dialog"
      >
        <p className="text-sm text-fg">{t("mail.removeLead")}</p>
        <ErrorNotice error={removeError} testId="mail-remove-error" />
        <div className="flex flex-wrap justify-end gap-2">
          <Button onClick={() => setRemoving(false)} data-testid="mail-remove-cancel">
            {t("common.cancel")}
          </Button>
          <Button
            variant="danger"
            busy={busy === "remove"}
            onClick={() => void remove()}
            data-testid="mail-remove-confirm"
          >
            {t("mail.remove")}
          </Button>
        </div>
      </Dialog>
      {dialog}
    </>
  );
}

export function MailPanel() {
  const { t } = useApp();
  const { org } = useSession();
  const state = useResource(`mail:${org?.organization_id ?? ""}`, (signal) => api.mail.get(signal));
  return (
    <div className="flex flex-col gap-4" data-testid="mail-panel">
      <p className="max-w-3xl text-sm text-muted">{t("mail.lead")}</p>
      <ResourceView state={state} rows={4}>
        {(data) => (
          <MailEditor
            key={`${data.configured}:${data.revision}`}
            current={data}
            onChanged={state.reload}
            onTested={state.reload}
          />
        )}
      </ResourceView>
    </div>
  );
}
