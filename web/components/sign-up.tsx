"use client";

import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { AuthFrame } from "@/components/auth-frame";
import { Button, ErrorNotice, LinkButton, Notice, TextField, TextLink } from "@/components/ui";
import { api } from "@/lib/api/browser";
import { PASSWORD_MIN, passwordProblem } from "@/lib/views/account";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function SignUp() {
  const { t } = useApp();
  const [form, setForm] = useState({ name: "", email: "", organization: "", password: "" });
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [sent, setSent] = useState("");
  const [open, setOpen] = useState<boolean | undefined>(undefined);
  useEffect(() => {
    const controller = new AbortController();
    api.installation
      .status(controller.signal)
      .then((status) => setOpen(status.signup === true))
      .catch(() => {
        if (!controller.signal.aborted) {
          setOpen(false);
        }
      });
    return () => controller.abort();
  }, []);
  const problems = {
    name: form.name.trim() === "",
    email: !EMAIL.test(form.email.trim()),
    organization: form.organization.trim() === "",
    password: passwordProblem(form.password),
  };
  const valid = !Object.values(problems).some(Boolean);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (!valid) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      await api.auth.signup({
        email: form.email.trim(),
        name: form.name.trim(),
        password: form.password,
        organization_name: form.organization.trim(),
      });
      setSent(form.email.trim());
      setForm({ name: "", email: "", organization: "", password: "" });
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  if (open === undefined) {
    return (
      <AuthFrame title={t("signup.title")} lead={t("common.loading")}>
        {null}
      </AuthFrame>
    );
  }
  if (!open) {
    return (
      <AuthFrame title={t("signup.closedTitle")} lead={t("signup.closedLead")}>
        <LinkButton href="/login" variant="primary" testId="signup-login">
          {t("signin.submit")}
        </LinkButton>
      </AuthFrame>
    );
  }
  if (sent !== "") {
    return (
      <AuthFrame title={t("signup.sentTitle")} lead={t("signup.sentLead", { email: sent })}>
        <Notice tone="info" live="status" testId="signup-sent">
          {t("signup.sentNote")}
        </Notice>
        <LinkButton href="/login" testId="signup-to-login">
          {t("signin.submit")}
        </LinkButton>
      </AuthFrame>
    );
  }
  return (
    <AuthFrame title={t("signup.title")} lead={t("signup.lead")}>
      <ErrorNotice error={error} testId="signup-error" />
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate data-testid="signup-form">
        <TextField
          label={t("signup.name")}
          name="name"
          autoComplete="name"
          required
          autoFocus
          maxLength={120}
          error={touched && problems.name ? t("signup.nameError") : undefined}
          value={form.name}
          onChange={(event) => setForm({ ...form, name: event.target.value })}
          testId="signup-name"
        />
        <TextField
          label={t("signin.email")}
          type="email"
          name="email"
          autoComplete="username"
          required
          maxLength={254}
          error={touched && problems.email ? t("signup.emailError") : undefined}
          value={form.email}
          onChange={(event) => setForm({ ...form, email: event.target.value })}
          testId="signup-email"
        />
        <TextField
          label={t("signup.organization")}
          hint={t("signup.organizationHint")}
          name="organization"
          autoComplete="organization"
          required
          maxLength={120}
          error={touched && problems.organization ? t("signup.organizationError") : undefined}
          value={form.organization}
          onChange={(event) => setForm({ ...form, organization: event.target.value })}
          testId="signup-organization"
        />
        <TextField
          label={t("signin.password")}
          hint={t("signup.passwordHint", { min: PASSWORD_MIN })}
          type="password"
          name="password"
          autoComplete="new-password"
          required
          maxLength={256}
          error={touched && problems.password ? t("signup.passwordError", { min: PASSWORD_MIN }) : undefined}
          value={form.password}
          onChange={(event) => setForm({ ...form, password: event.target.value })}
          testId="signup-password"
        />
        <Button type="submit" variant="primary" busy={busy} data-testid="signup-submit">
          {t("signup.submit")}
        </Button>
      </form>
      <p className="text-sm text-muted">
        {t("signup.haveAccount")}{" "}
        <TextLink href="/login" testId="signup-login">
          {t("signin.submit")}
        </TextLink>
      </p>
    </AuthFrame>
  );
}

export function VerifyEmail(props: { token: string }) {
  const { t } = useApp();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [done, setDone] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await api.auth.verifyEmail(props.token, password);
      setPassword("");
      setDone(true);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  if (props.token === "") {
    return (
      <AuthFrame title={t("verify.title")} lead={t("verify.lead")}>
        <Notice tone="warn" live="alert" title={t("verify.missingTitle")} testId="verify-missing">
          {t("verify.missingLead")}
        </Notice>
        <LinkButton href="/login">{t("signin.submit")}</LinkButton>
      </AuthFrame>
    );
  }
  if (done) {
    return (
      <AuthFrame title={t("verify.doneTitle")} lead={t("verify.doneLead")}>
        <Notice tone="ok" live="status" testId="verify-done">
          {t("verify.doneNote")}
        </Notice>
        <LinkButton href="/login?next=%2Fapp%2Fonboarding" variant="primary" testId="verify-to-login">
          {t("signin.submit")}
        </LinkButton>
      </AuthFrame>
    );
  }
  return (
    <AuthFrame title={t("verify.title")} lead={t("verify.lead")}>
      <ErrorNotice error={error} testId="verify-error" />
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate data-testid="verify-form">
        <TextField
          label={t("signin.password")}
          hint={t("verify.passwordHint")}
          type="password"
          name="password"
          autoComplete="current-password"
          required
          autoFocus
          maxLength={256}
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          testId="verify-password"
        />
        <Button
          type="submit"
          variant="primary"
          busy={busy}
          disabled={password === ""}
          data-testid="verify-submit"
        >
          {t("verify.submit")}
        </Button>
      </form>
    </AuthFrame>
  );
}
