"use client";

import Link from "next/link";
import { useId } from "react";
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from "react";
import type { TextareaHTMLAttributes } from "react";
import { useApp } from "@/components/app";
import { modalEvents, useModal } from "@/components/hooks";

export type Tone = "neutral" | "ok" | "warn" | "bad" | "info";

const TONES: Record<Tone, string> = {
  neutral: "bg-neutral-bg text-neutral-fg",
  ok: "bg-ok-bg text-ok-fg",
  warn: "bg-warn-bg text-warn-fg",
  bad: "bg-bad-bg text-bad-fg",
  info: "bg-info-bg text-info-fg",
};

const BUTTON_BASE =
  "inline-flex min-h-9 items-center justify-center gap-2 rounded-md border px-3.5 py-1.5 text-sm leading-5 font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-55 aria-disabled:cursor-progress aria-disabled:opacity-55";

const BUTTONS = {
  primary: "border-transparent bg-accent text-accent-fg shadow-sm hover:bg-accent-strong",
  secondary: "border-line bg-surface text-fg shadow-sm hover:bg-raised",
  danger: "border-transparent bg-danger text-danger-fg shadow-sm hover:bg-danger-strong",
  ghost: "border-transparent text-fg hover:bg-raised",
};

export type ButtonVariant = keyof typeof BUTTONS;

const INPUT =
  "block min-h-9 w-full rounded-md border border-line-strong bg-surface px-3 py-[7px] text-sm leading-5 text-fg shadow-sm transition-colors placeholder:text-muted read-only:bg-raised hover:border-fg/60 aria-[invalid=true]:border-bad-fg";

const SELECT = INPUT.replace(" read-only:bg-raised", "");

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

export function Button({
  variant = "secondary",
  busy = false,
  className,
  children,
  type = "button",
  onClick,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; busy?: boolean }) {
  const { t } = useApp();
  return (
    <button
      type={type}
      className={cx(BUTTON_BASE, BUTTONS[variant], className)}
      aria-disabled={busy || undefined}
      aria-busy={busy || undefined}
      onClick={(event) => {
        if (busy) {
          event.preventDefault();
          return;
        }
        onClick?.(event);
      }}
      {...rest}
    >
      {children}
      {busy ? <span className="sr-only">{t("common.busy")}</span> : null}
    </button>
  );
}

export function LinkButton(props: {
  href: string;
  variant?: ButtonVariant;
  children: ReactNode;
  testId?: string;
}) {
  return (
    <Link
      href={props.href}
      prefetch={false}
      className={cx(BUTTON_BASE, BUTTONS[props.variant ?? "secondary"])}
      data-testid={props.testId}
    >
      {props.children}
    </Link>
  );
}

export interface BackTarget {
  href: string;
  label: string;
}

export function BackLink(props: BackTarget & { testId?: string }) {
  return (
    <Link
      href={props.href}
      prefetch={false}
      className="-ml-1 inline-flex min-h-7 items-center gap-1 self-start rounded-md px-1 text-[13px] font-medium text-muted transition-colors hover:text-fg"
      data-testid={props.testId ?? "back-link"}
    >
      <svg viewBox="0 0 16 16" width="16" height="16" fill="none" aria-hidden="true" className="shrink-0">
        <path
          d="M10 3.5 5.5 8l4.5 4.5"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {props.label}
    </Link>
  );
}

export function TextLink(props: { href: string; children: ReactNode; testId?: string }) {
  return (
    <Link
      href={props.href}
      prefetch={false}
      className="font-medium text-link underline underline-offset-2 hover:no-underline"
      data-testid={props.testId}
    >
      {props.children}
    </Link>
  );
}

function FieldFrame(props: {
  id: string;
  label: string;
  hint?: ReactNode;
  error?: string;
  optional?: boolean;
  cell?: string;
  children: ReactNode;
}) {
  const { t } = useApp();
  return (
    <div className={cx("field", props.cell)}>
      <label htmlFor={props.id} data-slot="label" className="text-[13px] leading-5 font-medium text-fg">
        {props.label}
        {props.optional ? <span className="font-normal text-muted"> ({t("common.optional")})</span> : null}
      </label>
      {props.children}
      {props.hint || props.error ? (
        <div data-slot="notes" className="flex flex-col gap-1.5">
          {props.hint ? (
            <p id={`${props.id}-hint`} className="text-xs text-muted">
              {props.hint}
            </p>
          ) : null}
          {props.error ? (
            <p id={`${props.id}-error`} className="text-xs font-medium text-bad-fg" role="alert">
              {props.error}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function FieldRow(props: { children: ReactNode; className?: string; gap?: "wide"; testId?: string }) {
  return (
    <div
      className={cx("field-row", props.gap === "wide" && "field-row-wide", props.className)}
      data-field-row=""
      data-testid={props.testId}
    >
      {props.children}
    </div>
  );
}

export function FieldAction(props: {
  children: ReactNode;
  className?: string;
  cell?: string;
  testId?: string;
}) {
  return (
    <div className={cx("field-action", props.cell)} data-testid={props.testId}>
      <div data-slot="control" className={cx("flex min-h-9 flex-wrap items-center gap-2", props.className)}>
        {props.children}
      </div>
    </div>
  );
}

function described(id: string, hint: unknown, error: unknown): string | undefined {
  const ids = [hint ? `${id}-hint` : "", error ? `${id}-error` : ""].filter(Boolean).join(" ");
  return ids === "" ? undefined : ids;
}

interface FieldExtras {
  label: string;
  hint?: ReactNode;
  error?: string;
  optional?: boolean;
  cell?: string;
  testId?: string;
}

export function TextField({
  label,
  hint,
  error,
  optional,
  cell,
  testId,
  className,
  ...rest
}: InputHTMLAttributes<HTMLInputElement> & FieldExtras) {
  const id = useId();
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error} optional={optional} cell={cell}>
      <input
        id={id}
        data-slot="control"
        className={cx(INPUT, className)}
        aria-invalid={error ? true : undefined}
        aria-describedby={described(id, hint, error)}
        data-testid={testId}
        {...rest}
      />
    </FieldFrame>
  );
}

export function SelectField({
  label,
  hint,
  error,
  optional,
  cell,
  testId,
  className,
  children,
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement> & FieldExtras) {
  const id = useId();
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error} optional={optional} cell={cell}>
      <select
        id={id}
        data-slot="control"
        className={cx(SELECT, className)}
        aria-invalid={error ? true : undefined}
        aria-describedby={described(id, hint, error)}
        data-testid={testId}
        {...rest}
      >
        {children}
      </select>
    </FieldFrame>
  );
}

export function TextAreaField({
  label,
  hint,
  error,
  optional,
  cell,
  testId,
  className,
  ...rest
}: TextareaHTMLAttributes<HTMLTextAreaElement> & FieldExtras) {
  const id = useId();
  return (
    <FieldFrame id={id} label={label} hint={hint} error={error} optional={optional} cell={cell}>
      <textarea
        id={id}
        data-slot="control"
        rows={3}
        className={cx(INPUT, className)}
        aria-invalid={error ? true : undefined}
        aria-describedby={described(id, hint, error)}
        data-testid={testId}
        {...rest}
      />
    </FieldFrame>
  );
}

export function Badge(props: {
  tone?: Tone;
  children: ReactNode;
  testId?: string;
  data?: Record<string, string | number>;
}) {
  const data = Object.fromEntries(
    Object.entries(props.data ?? {}).map(([key, value]) => [`data-${key}`, value]),
  );
  return (
    <span
      className={cx(
        "inline-flex min-h-5.5 items-center gap-1 rounded-sm px-2 text-xs leading-5 font-medium whitespace-nowrap",
        TONES[props.tone ?? "neutral"],
      )}
      data-testid={props.testId}
      {...data}
    >
      {props.children}
    </span>
  );
}

const CALLOUTS: Record<Tone, { box: string; title: string; icon: string }> = {
  neutral: {
    box: "border-neutral-fg bg-neutral-bg",
    title: "text-neutral-fg",
    icon: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM8 7.3v3.7M8 5v.2",
  },
  ok: {
    box: "border-ok-fg bg-ok-bg",
    title: "text-ok-fg",
    icon: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM5.5 8.2 7.3 10l3.2-3.6",
  },
  warn: {
    box: "border-warn-fg bg-warn-bg",
    title: "text-warn-fg",
    icon: "M8 2.5 14 13H2L8 2.5zM8 6.5v3M8 11.2v.3",
  },
  bad: {
    box: "border-bad-fg bg-bad-bg",
    title: "text-bad-fg",
    icon: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM8 4.8v3.8M8 10.8v.2",
  },
  info: {
    box: "border-info-fg bg-info-bg",
    title: "text-info-fg",
    icon: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM8 7.3v3.7M8 5v.2",
  },
};

function Callout(props: {
  tone: Tone;
  role?: "alert" | "status";
  testId: string | undefined;
  data?: Record<string, string | undefined>;
  title?: string;
  children?: ReactNode;
}) {
  const style = CALLOUTS[props.tone];
  return (
    <div
      role={props.role}
      className={cx("flex gap-3 rounded-md border-l-[3px] py-3 pr-4 pl-3.5 text-sm text-fg", style.box)}
      data-testid={props.testId}
      {...props.data}
    >
      <svg
        viewBox="0 0 16 16"
        width="16"
        height="16"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
        focusable="false"
        className={cx("mt-0.5 shrink-0", style.title)}
      >
        <path d={style.icon} />
      </svg>
      <div className="min-w-0 flex-1 break-words">
        {props.title ? <p className={cx("font-semibold", style.title)}>{props.title}</p> : null}
        {props.children ? <div className={props.title ? "mt-0.5" : undefined}>{props.children}</div> : null}
      </div>
    </div>
  );
}

export function Notice(props: {
  tone?: Tone;
  title?: string;
  children?: ReactNode;
  live?: "alert" | "status";
  testId?: string;
}) {
  return (
    <Callout tone={props.tone ?? "info"} role={props.live} testId={props.testId} title={props.title}>
      {props.children}
    </Callout>
  );
}

export function ErrorNotice(props: { error: unknown; testId?: string; children?: ReactNode }) {
  const { t, problem } = useApp();
  if (props.error === undefined || props.error === null) {
    return null;
  }
  const info = problem(props.error);
  return (
    <Callout
      tone="bad"
      role="alert"
      testId={props.testId ?? "error"}
      data={{ "data-code": info.code }}
      title={info.message}
    >
      {info.detail ? <p>{info.detail}</p> : null}
      {info.requestId ? (
        <p className="mt-1 text-xs text-muted">
          {t("error.request")}: <code className="font-mono text-fg">{info.requestId}</code>
        </p>
      ) : null}
      {props.children ? <div className="mt-2.5">{props.children}</div> : null}
    </Callout>
  );
}

export function Loading(props: { label?: string }) {
  const { t } = useApp();
  return (
    <p role="status" className="py-6 text-sm text-muted" data-testid="loading">
      {props.label ?? t("common.loading")}
    </p>
  );
}

export function Card(props: {
  children: ReactNode;
  className?: string;
  testId?: string;
  labelledBy?: string;
}) {
  return (
    <div
      role={props.labelledBy ? "group" : undefined}
      aria-labelledby={props.labelledBy}
      className={cx("card rounded-xl border border-line bg-surface p-4 shadow-sm sm:p-5", props.className)}
      data-testid={props.testId}
    >
      {props.children}
    </div>
  );
}

export function Facts(props: { children: ReactNode }) {
  return (
    <dl className="grid grid-cols-[repeat(auto-fit,minmax(9.5rem,1fr))] gap-x-4 gap-y-3">{props.children}</dl>
  );
}

export function Fact(props: { label: string; children: ReactNode; testId?: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs leading-4 font-medium text-muted">{props.label}</dt>
      <dd className="mt-1 text-sm break-words text-fg" data-testid={props.testId}>
        {props.children}
      </dd>
    </div>
  );
}

export function PageHeader(props: { title: string; lead?: string; actions?: ReactNode; back?: BackTarget }) {
  return (
    <div className="flex flex-col gap-2">
      {props.back ? <BackLink href={props.back.href} label={props.back.label} /> : null}
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="flex min-w-0 flex-1 basis-80 flex-col">
          <h1
            className="text-xl leading-7 font-semibold tracking-[-0.01em] break-words text-fg sm:text-2xl sm:leading-8"
            tabIndex={-1}
            data-testid="page-title"
          >
            {props.title}
          </h1>
          {props.lead ? <p className="mt-1 max-w-3xl text-sm text-muted">{props.lead}</p> : null}
        </div>
        {props.actions ? <div className="flex flex-wrap items-center gap-2">{props.actions}</div> : null}
      </div>
    </div>
  );
}

export function Dialog(props: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  size?: "wide";
  testId?: string;
}) {
  const titleId = useId();
  const { open, onClose } = props;
  const ref = useModal(open);
  return (
    <dialog
      ref={ref}
      aria-labelledby={props.open ? titleId : undefined}
      {...modalEvents(onClose)}
      className={cx(
        "fade-in m-auto rounded-xl border border-line bg-surface p-0 text-fg shadow-xl",
        props.size === "wide" ? "w-[min(64rem,calc(100vw-2rem))]" : "w-[min(32rem,calc(100vw-2rem))]",
      )}
      data-testid={props.testId}
    >
      {props.open ? (
        <div className="flex flex-col gap-4 p-5 sm:p-6">
          <h2 id={titleId} className="text-base leading-6 font-semibold tracking-[-0.01em]">
            {props.title}
          </h2>
          {props.children}
        </div>
      ) : null}
    </dialog>
  );
}

export function CodeBlock(props: { children: string; label: string }) {
  return (
    <pre
      tabIndex={0}
      aria-label={props.label}
      className="max-h-64 overflow-auto rounded-md border border-line bg-raised p-3 font-mono text-xs leading-5 break-all whitespace-pre-wrap text-fg"
    >
      {props.children}
    </pre>
  );
}

export function IssueList(props: { issues: { code: string; detail: string }[]; testId?: string }) {
  if (props.issues.length === 0) {
    return null;
  }
  return (
    <ul className="flex flex-col gap-1.5" data-testid={props.testId}>
      {props.issues.map((issue, index) => (
        <li key={`${issue.code}-${index}`} className="text-sm text-fg">
          <code className="mr-2 rounded-sm bg-raised px-1.5 py-0.5 font-mono text-xs">{issue.code}</code>
          {issue.detail}
        </li>
      ))}
    </ul>
  );
}
