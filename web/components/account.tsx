"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import { useLoad } from "@/components/hooks";
import { useReauth } from "@/components/reauth";
import { AuthFrame } from "@/components/auth-frame";
import {
  Button,
  ErrorNotice,
  Fact,
  Facts,
  LinkButton,
  Loading,
  Notice,
  TextField,
  TextLink,
} from "@/components/ui";
import { api, writeCsrf } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import { PASSWORD_MIN, passwordProblem } from "@/lib/views/account";
import { roleLabel } from "@/lib/views/team";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function ResetPassword(props: { token: string }) {
  const { t } = useApp();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [done, setDone] = useState(false);
  const asking = props.token === "";
  const invalid = asking ? !EMAIL.test(email.trim()) : passwordProblem(password);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (invalid) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      if (asking) {
        await api.auth.forgotPassword(email.trim());
      } else {
        await api.auth.resetPassword(props.token, password);
        setPassword("");
      }
      setDone(true);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <AuthFrame
        title={asking ? t("reset.sentTitle") : t("reset.doneTitle")}
        lead={asking ? t("reset.sentLead") : t("reset.doneLead")}
      >
        <Notice tone={asking ? "info" : "ok"} live="status" testId={asking ? "reset-sent" : "reset-done"}>
          {asking ? t("reset.sentNote") : t("reset.doneNote")}
        </Notice>
        <LinkButton href="/login" variant="primary" testId="reset-to-login">
          {t("signin.submit")}
        </LinkButton>
      </AuthFrame>
    );
  }
  return (
    <AuthFrame
      title={asking ? t("reset.askTitle") : t("reset.title")}
      lead={asking ? t("reset.askLead") : t("reset.lead")}
    >
      <ErrorNotice error={error} testId="reset-error" />
      <form onSubmit={submit} className="flex flex-col gap-4" noValidate data-testid="reset-form">
        {asking ? (
          <TextField
            label={t("signin.email")}
            type="email"
            name="email"
            autoComplete="username"
            required
            autoFocus
            maxLength={254}
            error={touched && invalid ? t("signup.emailError") : undefined}
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            testId="reset-email"
          />
        ) : (
          <TextField
            label={t("reset.newPassword")}
            hint={t("signup.passwordHint", { min: PASSWORD_MIN })}
            type="password"
            name="password"
            autoComplete="new-password"
            required
            autoFocus
            maxLength={256}
            error={touched && invalid ? t("signup.passwordError", { min: PASSWORD_MIN }) : undefined}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            testId="reset-password"
          />
        )}
        <Button type="submit" variant="primary" busy={busy} data-testid="reset-submit">
          {asking ? t("reset.askSubmit") : t("reset.submit")}
        </Button>
      </form>
      <p className="text-sm text-muted">
        <TextLink href="/login">{t("signin.submit")}</TextLink>
      </p>
    </AuthFrame>
  );
}

export function AcceptInvitation(props: { token: string }) {
  const { t, label } = useApp();
  const invitation = useLoad(props.token === "" ? null : `invitation:${props.token}`, (signal) =>
    api.invitations.lookup(props.token, signal),
  );
  const session = useLoad(props.token === "" ? null : "invitation-session", async (signal) => {
    try {
      return (await api.auth.session(signal)).user.email;
    } catch (failure) {
      if (isApiError(failure) && failure.status === 401) {
        return "";
      }
      throw failure;
    }
  });
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [done, setDone] = useState<"" | "joined" | "registered">("");

  if (props.token === "" || isApiError(invitation.error, "INVITATION_INVALID")) {
    return (
      <AuthFrame title={t("invite.title")} lead={t("invite.lead")}>
        <Notice tone="warn" live="alert" title={t("invite.invalidTitle")} testId="invite-invalid">
          {t("invite.invalidLead")}
        </Notice>
        <LinkButton href="/login">{t("signin.submit")}</LinkButton>
      </AuthFrame>
    );
  }
  if (invitation.error !== undefined || session.error !== undefined) {
    return (
      <AuthFrame title={t("invite.title")} lead={t("invite.lead")}>
        <ErrorNotice error={invitation.error ?? session.error} testId="invite-error" />
      </AuthFrame>
    );
  }
  if (invitation.data === undefined || session.data === undefined) {
    return (
      <AuthFrame title={t("invite.title")} lead={t("invite.lead")}>
        <Loading label={t("common.loading")} />
      </AuthFrame>
    );
  }
  const preview = invitation.data;
  const signedIn = session.data;
  const facts = (
    <Facts>
      <Fact label={t("invite.organization")} testId="invite-organization">
        {preview.organization_name}
      </Fact>
      <Fact label={t("signin.email")}>{preview.email}</Fact>
      <Fact label={t("invite.role")} testId="invite-role-name">
        {roleLabel(label, preview)}
      </Fact>
      {preview.environment_name ? (
        <Fact label={t("team.scope")} testId="invite-scope-name">
          {preview.environment_name}
        </Fact>
      ) : null}
    </Facts>
  );
  if (done !== "") {
    return (
      <AuthFrame
        title={t("invite.doneTitle")}
        lead={t("invite.doneLead", { organization: preview.organization_name })}
      >
        <Notice tone="ok" live="status" testId="invite-done">
          {done === "joined" ? t("invite.joinedNote") : t("invite.registeredNote")}
        </Notice>
        <LinkButton
          href={done === "joined" ? "/app" : "/login?next=%2Fapp"}
          variant="primary"
          testId="invite-continue"
        >
          {done === "joined" ? t("site.nav.workspace") : t("signin.submit")}
        </LinkButton>
      </AuthFrame>
    );
  }
  async function run(action: () => Promise<unknown>, outcome: "joined" | "registered") {
    setBusy(true);
    setError(undefined);
    try {
      await action();
      setPassword("");
      setDone(outcome);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  if (signedIn !== "") {
    const same = signedIn.toLowerCase() === preview.email.toLowerCase();
    return (
      <AuthFrame title={t("invite.title")} lead={t("invite.lead")}>
        {facts}
        <ErrorNotice error={error} testId="invite-error" />
        {same ? (
          <Button
            variant="primary"
            busy={busy}
            onClick={() => void run(() => api.invitations.accept(props.token), "joined")}
            data-testid="invite-accept"
          >
            {t("invite.accept")}
          </Button>
        ) : (
          <>
            <Notice tone="warn" title={t("invite.otherTitle")} testId="invite-other-account">
              {t("invite.otherLead", { current: signedIn, invited: preview.email })}
            </Notice>
            <Button
              busy={busy}
              onClick={() => {
                setBusy(true);
                void api.auth
                  .logout()
                  .catch(() => undefined)
                  .finally(() => {
                    writeCsrf(null);
                    window.location.reload();
                  });
              }}
              data-testid="invite-sign-out"
            >
              {t("shell.signOut")}
            </Button>
          </>
        )}
      </AuthFrame>
    );
  }
  const problems = { name: name.trim() === "", password: passwordProblem(password) };
  function register(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (problems.name || problems.password) {
      return;
    }
    void run(() => api.invitations.register(props.token, name.trim(), password), "registered");
  }
  return (
    <AuthFrame title={t("invite.title")} lead={t("invite.lead")}>
      {facts}
      <ErrorNotice error={error} testId="invite-error" />
      <form onSubmit={register} className="flex flex-col gap-4" noValidate data-testid="invite-register">
        <TextField
          label={t("signup.name")}
          name="name"
          autoComplete="name"
          required
          maxLength={120}
          error={touched && problems.name ? t("signup.nameError") : undefined}
          value={name}
          onChange={(event) => setName(event.target.value)}
          testId="invite-name"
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
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          testId="invite-password"
        />
        <Button type="submit" variant="primary" busy={busy} data-testid="invite-register-submit">
          {t("invite.register")}
        </Button>
      </form>
      <p className="text-sm text-muted">
        {t("invite.haveAccount")}{" "}
        <TextLink
          href={`/login?next=${encodeURIComponent(`/accept-invitation?token=${props.token}`)}`}
          testId="invite-login"
        >
          {t("signin.submit")}
        </TextLink>
      </p>
    </AuthFrame>
  );
}

export function SecondStepSetup(props: { onDone: () => void }) {
  const { t } = useApp();
  const { guard, dialog } = useReauth();
  const [enrolled, setEnrolled] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(undefined);
    try {
      await action();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  if (codes !== null) {
    return (
      <div className="flex flex-col gap-3" data-testid="second-step-codes">
        <Notice tone="warn" title={t("secondStep.codesTitle")}>
          {t("secondStep.codesLead")}
        </Notice>
        <ul
          className="grid grid-cols-2 gap-1 font-mono text-sm text-fg"
          aria-label={t("secondStep.codesTitle")}
        >
          {codes.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
        <div>
          <Button variant="primary" onClick={props.onDone} data-testid="second-step-done">
            {t("secondStep.done")}
          </Button>
        </div>
      </div>
    );
  }
  if (enrolled === null) {
    return (
      <div className="flex flex-col gap-3">
        <ErrorNotice error={error} testId="second-step-error" />
        <div>
          <Button
            variant="primary"
            busy={busy}
            onClick={() => void run(async () => setEnrolled(await guard(() => api.auth.mfaEnroll())))}
            data-testid="second-step-start"
          >
            {t("secondStep.start")}
          </Button>
        </div>
        {dialog}
      </div>
    );
  }
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        void run(async () => setCodes((await api.auth.mfaActivate(code)).recovery_codes ?? []));
      }}
      noValidate
      className="flex flex-col gap-3"
      data-testid="second-step-form"
    >
      <p className="text-sm text-muted">{t("secondStep.secretLead")}</p>
      <Facts>
        <Fact label={t("secondStep.secret")}>
          <code className="text-xs break-all" data-testid="second-step-secret">
            {enrolled.secret}
          </code>
        </Fact>
        <Fact label={t("secondStep.uri")}>
          <code className="text-xs break-all">{enrolled.otpauth_uri}</code>
        </Fact>
      </Facts>
      <ErrorNotice error={error} testId="second-step-error" />
      <TextField
        label={t("signin.code")}
        hint={t("signin.codeHint")}
        inputMode="numeric"
        autoComplete="one-time-code"
        value={code}
        onChange={(event) => setCode(event.target.value)}
        testId="second-step-code"
      />
      <div>
        <Button
          type="submit"
          variant="primary"
          busy={busy}
          disabled={code.trim() === ""}
          data-testid="second-step-activate"
        >
          {t("secondStep.activate")}
        </Button>
      </div>
    </form>
  );
}
