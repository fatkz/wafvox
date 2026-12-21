"use client";

import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import { Icon } from "@/components/kit";
import { Button, LinkButton } from "@/components/ui";

function Fallback(props: { title: string; lead: string; action: ReactNode }) {
  return (
    <main className="flex min-h-dvh items-center justify-center px-4 py-12">
      <div className="flex w-full max-w-md flex-col items-start gap-4 rounded-xl border border-line bg-surface p-6 shadow-md sm:p-8">
        <span className="flex size-9 items-center justify-center rounded-lg border border-line bg-raised text-muted">
          <Icon name="info" />
        </span>
        <div className="flex flex-col gap-1.5">
          <h1 className="text-xl leading-7 font-semibold tracking-[-0.01em] text-fg">{props.title}</h1>
          <p className="text-sm text-muted">{props.lead}</p>
        </div>
        {props.action}
      </div>
    </main>
  );
}

export function NotFoundView() {
  const { t } = useApp();
  return (
    <Fallback
      title={t("fallback.notFoundTitle")}
      lead={t("fallback.notFoundLead")}
      action={
        <LinkButton href="/app" variant="primary">
          {t("fallback.home")}
        </LinkButton>
      }
    />
  );
}

export function ErrorView(props: { reset: () => void }) {
  const { t } = useApp();
  return (
    <Fallback
      title={t("fallback.errorTitle")}
      lead={t("fallback.errorLead")}
      action={
        <Button variant="primary" onClick={props.reset}>
          {t("common.retry")}
        </Button>
      }
    />
  );
}
