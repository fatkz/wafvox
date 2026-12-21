"use client";

import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { AuthFrame } from "@/components/auth-frame";
import { Button, ErrorNotice, LinkButton, TextField, TextLink } from "@/components/ui";
import { api, writeCsrf } from "@/lib/api/browser";
import { safeNext } from "@/lib/prefs";
import { landingAfterSignIn } from "@/lib/views/first-run";

export function SignIn(props: { next: string }) {
  const { t } = useApp();
  const [stage, setStage] = useState<"credentials" | "mfa">("credentials");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [setupNeeded, setSetupNeeded] = useState(false);
  const [signupOpen, setSignupOpen] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    api.installation
      .status(controller.signal)
      .then((status) => {
        setSetupNeeded(status.needed === true);
        setSignupOpen(status.signup === true);
      })
      .catch(() => undefined);
    return () => controller.abort();
  }, []);

  async function enter() {
    window.location.assign(await landingAfterSignIn(safeNext(props.next)));
  }

  async function submitCredentials(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const result = await api.auth.login(email.trim(), password);
      writeCsrf(result.csrf_token);
      setPassword("");
      if (result.mfa_required) {
        setStage("mfa");
        setBusy(false);
        return;
      }
      await enter();
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }

  async function submitCode(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const result = await api.auth.verifyMfa(code.replaceAll(" ", ""));
      writeCsrf(result.csrf_token);
      await enter();
    } catch (failure) {
      setError(failure);
      setBusy(false);
    }
  }

  if (setupNeeded && stage === "credentials") {
    return (
      <AuthFrame title={t("signin.setupTitle")} lead={t("signin.setupLead")}>
        <LinkButton href="/setup" variant="primary" testId="signin-setup">
          {t("signin.setupAction")}
        </LinkButton>
      </AuthFrame>
    );
  }

  return (
    <AuthFrame
      title={stage === "credentials" ? t("signin.title") : t("signin.mfaTitle")}
      lead={stage === "credentials" ? t("signin.lead") : t("signin.mfaLead")}
    >
      <ErrorNotice error={error} testId="signin-error" />
      {stage === "credentials" ? (
        <form key="credentials" onSubmit={submitCredentials} className="flex flex-col gap-4" noValidate>
          <TextField
            label={t("signin.email")}
            type="email"
            name="email"
            autoComplete="username"
            required
            autoFocus
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            testId="signin-email"
          />
          <TextField
            label={t("signin.password")}
            type="password"
            name="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            testId="signin-password"
          />
          <Button
            type="submit"
            variant="primary"
            busy={busy}
            disabled={email.trim() === "" || password === ""}
            data-testid="signin-submit"
          >
            {t("signin.submit")}
          </Button>
        </form>
      ) : (
        <form key="mfa" onSubmit={submitCode} className="flex flex-col gap-4" noValidate>
          <TextField
            label={t("signin.code")}
            hint={t("signin.codeHint")}
            name="code"
            inputMode="numeric"
            autoComplete="one-time-code"
            required
            autoFocus
            value={code}
            onChange={(event) => setCode(event.target.value)}
            testId="signin-code"
          />
          <Button
            type="submit"
            variant="primary"
            busy={busy}
            disabled={code.trim() === ""}
            data-testid="signin-code-submit"
          >
            {t("signin.verify")}
          </Button>
        </form>
      )}
      {stage === "credentials" ? (
        <>
          <p className="text-sm text-muted">
            <TextLink href="/reset-password" testId="signin-forgot">
              {t("signin.forgot")}
            </TextLink>
          </p>
          {signupOpen ? (
            <p className="text-sm text-muted">
              {t("signin.noAccount")}{" "}
              <TextLink href="/signup" testId="signin-signup">
                {t("signup.submit")}
              </TextLink>
            </p>
          ) : null}
        </>
      ) : null}
    </AuthFrame>
  );
}
