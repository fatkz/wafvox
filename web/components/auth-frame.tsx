"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import { Brand } from "@/components/brand";
import { LanguageSwitch, ThemeSwitch } from "@/components/prefs";
import { BackLink, cx } from "@/components/ui";
import type { BackTarget } from "@/components/ui";

export function AuthFrame(props: {
  title: string;
  lead: string;
  children: ReactNode;
  wide?: boolean;
  back?: BackTarget | null;
}) {
  const { t } = useApp();
  const back = props.back === undefined ? { href: "/", label: t("common.backHome") } : props.back;
  return (
    <div className="flex min-h-dvh flex-col">
      <header className="border-b border-line bg-surface">
        <div className="mx-auto flex min-h-14 w-full max-w-6xl flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-2 sm:px-6">
          <Link href="/" prefetch={false} className="rounded-md">
            <Brand />
          </Link>
          <div className="flex flex-wrap items-center gap-2">
            <LanguageSwitch />
            <ThemeSwitch />
          </div>
        </div>
      </header>
      <main className="flex flex-1 justify-center px-4 py-10 sm:py-16">
        <div className={cx("flex w-full flex-col gap-4", props.wide ? "max-w-2xl" : "max-w-[26rem]")}>
          {back ? <BackLink href={back.href} label={back.label} /> : null}
          <div className="rounded-xl border border-line bg-surface p-6 shadow-md sm:p-8">
            <h1
              className="text-xl leading-7 font-semibold tracking-[-0.01em] text-fg"
              tabIndex={-1}
              data-testid="page-title"
            >
              {props.title}
            </h1>
            <p className="mt-1.5 text-sm text-muted">{props.lead}</p>
            <div className="mt-6 flex flex-col gap-4">{props.children}</div>
          </div>
        </div>
      </main>
    </div>
  );
}
