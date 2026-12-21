"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import { Wordmark } from "@/components/brand";
import { Icon } from "@/components/kit";
import { LanguageSwitch, ThemeToggle } from "@/components/prefs";
import { LinkButton, cx } from "@/components/ui";
import type { Key } from "@/lib/i18n/index";

const LINKS: readonly { href: string; label: Key; testId: string }[] = [
  { href: "/#how", label: "site.nav.how", testId: "site-nav-how" },
  { href: "/#integrations", label: "site.nav.integrations", testId: "site-nav-integrations" },
  { href: "/docs", label: "site.nav.docs", testId: "site-nav-docs" },
  { href: "/open-source", label: "site.nav.openSource", testId: "site-nav-open-source" },
];

const COLUMNS: readonly { title: Key; links: readonly { href: string; label: Key }[] }[] = [
  {
    title: "site.footer.product",
    links: [
      { href: "/#how", label: "site.nav.how" },
      { href: "/#integrations", label: "site.nav.integrations" },
      { href: "/#demo", label: "site.hero.demo" },
    ],
  },
  {
    title: "site.footer.documentation",
    links: [
      { href: "/docs", label: "docs.nav.install" },
      { href: "/docs/integrations/nginx", label: "docs.nav.nginx" },
      { href: "/docs/integrations/apache", label: "docs.nav.apache" },
    ],
  },
  {
    title: "site.footer.project",
    links: [
      { href: "/open-source", label: "site.nav.openSource" },
      { href: "/login", label: "signin.submit" },
    ],
  },
];

const PANEL_ID = "site-menu-panel";

export function SiteFrame(props: { signedIn: boolean; children: ReactNode }) {
  const { t, product } = useApp();
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const [route, setRoute] = useState(pathname);
  const header = useRef<HTMLElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  const first = useRef<HTMLAnchorElement>(null);
  if (route !== pathname) {
    setRoute(pathname);
    setOpen(false);
  }
  useEffect(() => {
    if (!open) {
      return;
    }
    first.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
        toggle.current?.focus();
      }
    };
    const onPointer = (event: PointerEvent) => {
      if (header.current && !header.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointer);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onPointer);
    };
  }, [open]);
  return (
    <div className="flex min-h-dvh flex-col">
      <a
        href="#content"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-30 focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-accent-fg"
      >
        {t("shell.skip")}
      </a>
      <header
        ref={header}
        className="sticky top-0 z-20 border-b border-line bg-bg/85 backdrop-blur-md backdrop-saturate-150"
      >
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 lg:grid lg:grid-cols-[1fr_auto_1fr] lg:gap-6">
          <Link
            href="/"
            prefetch={false}
            aria-label={t("site.home", { product })}
            className="justify-self-start rounded-md"
          >
            <Wordmark />
          </Link>
          <button
            ref={toggle}
            type="button"
            aria-expanded={open}
            aria-controls={PANEL_ID}
            onClick={() => setOpen(!open)}
            className="inline-flex size-10 items-center justify-center rounded-md border border-line bg-surface text-fg shadow-sm hover:bg-raised lg:hidden"
            data-testid="site-menu"
          >
            <Icon name={open ? "close" : "menu"} />
            <span className="sr-only">{t("site.nav.menu")}</span>
          </button>
          <div
            id={PANEL_ID}
            className={cx(
              open ? "flex" : "hidden",
              "absolute inset-x-0 top-full max-h-[calc(100dvh-4rem)] flex-col gap-4 overflow-y-auto border-b border-line bg-surface px-4 pt-3 pb-5 shadow-md sm:px-6 lg:contents",
            )}
          >
            <nav aria-label={t("site.nav.label")} className="lg:justify-self-center">
              <ul className="flex flex-col lg:flex-row lg:items-center lg:gap-1">
                {LINKS.map((link, index) => (
                  <li key={link.href}>
                    <Link
                      ref={index === 0 ? first : undefined}
                      href={link.href}
                      prefetch={false}
                      onClick={() => setOpen(false)}
                      className="flex min-h-11 items-center rounded-md px-3 text-[15px] font-medium text-fg hover:bg-raised lg:min-h-9 lg:text-sm lg:text-muted lg:hover:text-fg"
                      data-testid={link.testId}
                    >
                      {t(link.label)}
                    </Link>
                  </li>
                ))}
              </ul>
            </nav>
            <div className="flex flex-wrap items-center gap-2 border-t border-line pt-4 lg:flex-nowrap lg:justify-self-end lg:border-0 lg:pt-0">
              <LanguageSwitch />
              <ThemeToggle />
              <span className="ml-auto lg:ml-1">
                <LinkButton
                  href={props.signedIn ? "/app" : "/login"}
                  variant={props.signedIn ? "primary" : "secondary"}
                  testId="site-sign-in"
                >
                  {props.signedIn ? t("site.nav.workspace") : t("signin.submit")}
                </LinkButton>
              </span>
            </div>
          </div>
        </div>
      </header>
      <main id="content" className="flex-1">
        {props.children}
      </main>
      <footer className="border-t border-line bg-surface">
        <div className="mx-auto grid max-w-6xl gap-10 px-4 py-12 sm:px-6 md:grid-cols-[minmax(0,1.4fr)_minmax(0,2fr)]">
          <div className="flex max-w-sm flex-col gap-4">
            <Wordmark />
            <p className="text-sm leading-6 text-muted">{t("site.footer.tagline")}</p>
            <p className="text-xs leading-5 text-muted">{t("site.footer.licence", { product })}</p>
          </div>
          <nav aria-label={t("site.footer.label")} className="grid grid-cols-2 gap-8 sm:grid-cols-3">
            {COLUMNS.map((column) => (
              <div key={column.title} className="flex flex-col gap-3">
                <h2 className="text-xs font-semibold tracking-wide text-fg uppercase">{t(column.title)}</h2>
                <ul className="flex flex-col gap-1">
                  {column.links.map((link) => (
                    <li key={link.href}>
                      <Link
                        href={link.href}
                        prefetch={false}
                        className="flex min-h-8 items-center text-sm text-muted hover:text-fg"
                      >
                        {t(link.label)}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </nav>
        </div>
      </footer>
    </div>
  );
}
