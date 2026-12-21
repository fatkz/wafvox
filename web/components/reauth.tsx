"use client";

import { useCallback, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { useApp } from "@/components/app";
import { useSession } from "@/components/session";
import { Button, Dialog, ErrorNotice, TextField } from "@/components/ui";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";

function ReauthForm(props: { mfa: boolean; onDone: (ok: boolean) => void }) {
  const { t } = useApp();
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await api.auth.reauth(password, code.replaceAll(" ", ""));
      props.onDone(true);
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
      <ErrorNotice error={error} testId="reauth-error" />
      <TextField
        label={t("signin.password")}
        type="password"
        autoComplete="current-password"
        required
        autoFocus
        value={password}
        onChange={(event) => setPassword(event.target.value)}
        testId="reauth-password"
      />
      {props.mfa ? (
        <TextField
          label={t("signin.code")}
          inputMode="numeric"
          autoComplete="one-time-code"
          required
          value={code}
          onChange={(event) => setCode(event.target.value)}
          testId="reauth-code"
        />
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button onClick={() => props.onDone(false)}>{t("common.cancel")}</Button>
        <Button
          type="submit"
          variant="primary"
          busy={busy}
          disabled={password === "" || (props.mfa && code === "")}
          data-testid="reauth-submit"
        >
          {t("reauth.submit")}
        </Button>
      </div>
    </form>
  );
}

export function useReauth(): { guard: <T>(action: () => Promise<T>) => Promise<T>; dialog: ReactNode } {
  const { t } = useApp();
  const { view } = useSession();
  const [pending, setPending] = useState<{ resolve: (ok: boolean) => void } | null>(null);

  const guard = useCallback(async <T,>(action: () => Promise<T>): Promise<T> => {
    try {
      return await action();
    } catch (error) {
      if (!isApiError(error, "REAUTH_REQUIRED")) {
        throw error;
      }
      const confirmed = await new Promise<boolean>((resolve) => setPending({ resolve }));
      if (!confirmed) {
        throw error;
      }
      return action();
    }
  }, []);

  function finish(ok: boolean) {
    pending?.resolve(ok);
    setPending(null);
  }

  const dialog = (
    <Dialog
      open={pending !== null}
      title={t("reauth.title")}
      onClose={() => finish(false)}
      testId="reauth-dialog"
    >
      <ReauthForm mfa={view.user.mfa_enabled} onDone={finish} />
    </Dialog>
  );
  return { guard, dialog };
}
