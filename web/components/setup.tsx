"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { useApp } from "@/components/app";
import { AuthFrame } from "@/components/auth-frame";
import { LanguageSwitch, ThemeSwitch } from "@/components/prefs";
import {
  Button,
  ErrorNotice,
  Fact,
  Facts,
  LinkButton,
  Loading,
  Notice,
  TextField,
  cx,
} from "@/components/ui";
import { api, writeCsrf } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import { PASSWORD_MIN, passwordProblem } from "@/lib/views/account";
import { landingAfterSetup } from "@/lib/views/first-run";

const STEPS = ["welcome", "organization", "admin", "review"] as const;
type Step = (typeof STEPS)[number];

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const FIELD_STEPS: Record<string, Step> = {
  EMAIL_INVALID: "admin",
  NAME_INVALID: "admin",
  PASSWORD_WEAK: "admin",
  ORGANIZATION_NAME_INVALID: "organization",
};

const EMPTY = { code: "", organization: "", name: "", email: "", password: "", confirm: "" };

function StepSection(props: { id: Step; title: string; lead: string; children: ReactNode }) {
  return (
    <section
      aria-labelledby={`setup-heading-${props.id}`}
      className="flex flex-col gap-4"
      data-testid={`setup-${props.id}`}
    >
      <div>
        <h2 id={`setup-heading-${props.id}`} className="text-base font-semibold text-fg">
          {props.title}
        </h2>
        <p className="mt-1 text-sm text-muted">{props.lead}</p>
      </div>
      {props.children}
    </section>
  );
}

export function Setup(props: { token: string }) {
  const { t, lang, theme } = useApp();
  const router = useRouter();
  const [phase, setPhase] = useState<"loading" | "open" | "done">("loading");
  const [installed, setInstalled] = useState(false);
  const [statusError, setStatusError] = useState<unknown>(undefined);
  const [linkToken, setLinkToken] = useState(props.token);
  const [step, setStep] = useState<Step>("welcome");
  const [form, setForm] = useState(EMPTY);
  const [checked, setChecked] = useState<Partial<Record<Step, boolean>>>({});
  const [rejected, setRejected] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (props.token !== "") {
      window.history.replaceState(null, "", "/setup");
    }
  }, [props.token]);

  useEffect(() => {
    const controller = new AbortController();
    api.installation
      .status(controller.signal)
      .then((status) => {
        setInstalled(status.demo === false);
        setPhase(status.needed === true ? "open" : "done");
      })
      .catch((failure: unknown) => {
        if (!controller.signal.aborted) {
          setStatusError(failure);
          setPhase("open");
        }
      });
    return () => controller.abort();
  }, []);

  const problems = {
    code: linkToken === "" && form.code.trim() === "",
    organization: form.organization.trim() === "",
    name: form.name.trim() === "",
    email: !EMAIL.test(form.email.trim()),
    password: passwordProblem(form.password),
    confirm: form.confirm !== form.password,
  };
  const blocked: Record<Step, boolean> = {
    welcome: problems.code,
    organization: problems.organization,
    admin: problems.name || problems.email || problems.password || problems.confirm,
    review: false,
  };
  const index = STEPS.indexOf(step);

  function update(field: keyof typeof EMPTY, value: string) {
    setForm((previous) => ({ ...previous, [field]: value }));
  }

  function move(target: Step) {
    setError(undefined);
    setStep(target);
  }

  async function complete() {
    setBusy(true);
    setError(undefined);
    setRejected(false);
    try {
      const result = await api.installation.complete({
        setup_token: linkToken !== "" ? linkToken : form.code.trim(),
        email: form.email.trim(),
        name: form.name.trim(),
        password: form.password,
        organization_name: form.organization.trim(),
      });
      writeCsrf(result.csrf_token);
      setForm(EMPTY);
      router.replace(await landingAfterSetup());
    } catch (failure) {
      setBusy(false);
      if (isApiError(failure, "SETUP_TOKEN_INVALID")) {
        setLinkToken("");
        setForm((previous) => ({ ...previous, code: "" }));
        setChecked((previous) => ({ ...previous, welcome: false }));
        setRejected(true);
        setStep("welcome");
        return;
      }
      if (isApiError(failure, "NOT_FOUND")) {
        setForm(EMPTY);
        setPhase("done");
        return;
      }
      setError(failure);
      const target = isApiError(failure) ? FIELD_STEPS[failure.code] : undefined;
      if (target !== undefined) {
        setStep(target);
      }
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (step === "review") {
      void complete();
      return;
    }
    setChecked((previous) => ({ ...previous, [step]: true }));
    if (blocked[step]) {
      return;
    }
    const next = STEPS[index + 1];
    if (next !== undefined) {
      move(next);
    }
  }

  if (phase === "loading") {
    return (
      <AuthFrame title={t("setup.title")} lead={t("setup.lead")} wide>
        <Loading />
      </AuthFrame>
    );
  }
  if (phase === "done") {
    return (
      <AuthFrame title={t("setup.doneTitle")} lead={t("setup.doneLead")}>
        <LinkButton href="/login" variant="primary" testId="setup-signin">
          {t("signin.submit")}
        </LinkButton>
      </AuthFrame>
    );
  }

  const shown = (current: Step, problem: boolean) => checked[current] === true && problem;
  const previous = STEPS[index - 1];

  return (
    <AuthFrame title={t("setup.title")} lead={t("setup.lead")} wide>
      <ol aria-label={t("setup.steps")} className="grid grid-cols-4 gap-2" data-testid="setup-steps">
        {STEPS.map((item, position) => (
          <li
            key={item}
            aria-current={item === step ? "step" : undefined}
            className={cx(
              "flex min-w-0 flex-col gap-1.5 border-t-2 pt-2 text-xs",
              position <= index ? "border-accent" : "border-line",
            )}
            data-testid={`setup-step-${item}`}
          >
            <span className="font-medium text-muted tabular-nums">{position + 1}</span>
            <span
              className={
                item === step
                  ? "truncate font-semibold text-fg"
                  : "sr-only text-muted sm:not-sr-only sm:truncate"
              }
            >
              {t(`setup.step.${item}`)}
            </span>
          </li>
        ))}
      </ol>
      <p className="sr-only" aria-live="polite">
        {t("setup.stepOf", { current: index + 1, total: STEPS.length })}
      </p>
      <ErrorNotice error={statusError} testId="setup-status-error" />
      <form onSubmit={submit} className="flex flex-col gap-5" noValidate data-testid="setup-form">
        <ErrorNotice error={error} testId="setup-error" />
        {step === "welcome" ? (
          <StepSection id="welcome" title={t("setup.step.welcome")} lead={t("setup.welcomeLead")}>
            {rejected ? (
              <Notice tone="bad" live="alert" title={t("setup.codeInvalidTitle")} testId="setup-code-invalid">
                {t(installed ? "setup.codeInvalidInstall" : "setup.codeInvalid")}
              </Notice>
            ) : null}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-sm font-medium text-fg">{t("prefs.language")}</span>
              <LanguageSwitch />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-sm font-medium text-fg">{t("prefs.theme")}</span>
              <ThemeSwitch />
            </div>
            {linkToken === "" ? (
              <TextField
                label={t("setup.code")}
                hint={t(installed ? "setup.codeHintInstall" : "setup.codeHint")}
                name="setup-code"
                autoComplete="off"
                spellCheck={false}
                required
                maxLength={256}
                error={shown("welcome", problems.code) ? t("setup.codeError") : undefined}
                value={form.code}
                onChange={(event) => update("code", event.target.value)}
                testId="setup-code"
              />
            ) : (
              <Notice tone="info" testId="setup-code-link">
                {t("setup.codeFromLink")}
              </Notice>
            )}
          </StepSection>
        ) : null}
        {step === "organization" ? (
          <StepSection
            id="organization"
            title={t("setup.step.organization")}
            lead={t("setup.organizationLead")}
          >
            <TextField
              label={t("signup.organization")}
              hint={t("signup.organizationHint")}
              name="organization"
              autoComplete="organization"
              required
              autoFocus
              maxLength={120}
              error={shown("organization", problems.organization) ? t("signup.organizationError") : undefined}
              value={form.organization}
              onChange={(event) => update("organization", event.target.value)}
              testId="setup-organization-name"
            />
          </StepSection>
        ) : null}
        {step === "admin" ? (
          <StepSection id="admin" title={t("setup.step.admin")} lead={t("setup.adminLead")}>
            <TextField
              label={t("signup.name")}
              name="name"
              autoComplete="name"
              required
              autoFocus
              maxLength={120}
              error={shown("admin", problems.name) ? t("signup.nameError") : undefined}
              value={form.name}
              onChange={(event) => update("name", event.target.value)}
              testId="setup-name"
            />
            <TextField
              label={t("signin.email")}
              type="email"
              name="email"
              autoComplete="username"
              required
              maxLength={254}
              error={shown("admin", problems.email) ? t("signup.emailError") : undefined}
              value={form.email}
              onChange={(event) => update("email", event.target.value)}
              testId="setup-email"
            />
            <TextField
              label={t("signin.password")}
              hint={t("signup.passwordHint", { min: PASSWORD_MIN })}
              type="password"
              name="password"
              autoComplete="new-password"
              required
              maxLength={256}
              error={
                shown("admin", problems.password)
                  ? t("signup.passwordError", { min: PASSWORD_MIN })
                  : undefined
              }
              value={form.password}
              onChange={(event) => update("password", event.target.value)}
              testId="setup-password"
            />
            <TextField
              label={t("setup.confirm")}
              type="password"
              name="confirm"
              autoComplete="new-password"
              required
              maxLength={256}
              error={shown("admin", problems.confirm) ? t("setup.confirmError") : undefined}
              value={form.confirm}
              onChange={(event) => update("confirm", event.target.value)}
              testId="setup-confirm"
            />
          </StepSection>
        ) : null}
        {step === "review" ? (
          <StepSection id="review" title={t("setup.step.review")} lead={t("setup.reviewLead")}>
            <Facts>
              <Fact label={t("signup.organization")} testId="setup-review-organization">
                {form.organization.trim()}
              </Fact>
              <Fact label={t("signup.name")} testId="setup-review-name">
                {form.name.trim()}
              </Fact>
              <Fact label={t("signin.email")} testId="setup-review-email">
                {form.email.trim()}
              </Fact>
              <Fact label={t("signin.password")} testId="setup-review-password">
                {t("setup.passwordChosen")}
              </Fact>
              <Fact label={t("prefs.language")} testId="setup-review-language">
                {t(`prefs.language.${lang}`)}
              </Fact>
              <Fact label={t("prefs.theme")} testId="setup-review-theme">
                {t(`prefs.theme.${theme}`)}
              </Fact>
            </Facts>
          </StepSection>
        ) : null}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
          {previous !== undefined ? (
            <Button onClick={() => move(previous)} disabled={busy} data-testid="setup-back">
              {t("common.back")}
            </Button>
          ) : (
            <span />
          )}
          {step === "review" ? (
            <Button type="submit" variant="primary" busy={busy} data-testid="setup-submit">
              {t("setup.submit")}
            </Button>
          ) : (
            <Button type="submit" variant="primary" data-testid="setup-next">
              {t("setup.next")}
            </Button>
          )}
        </div>
      </form>
    </AuthFrame>
  );
}
