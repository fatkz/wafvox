"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useId, useRef, useState, useSyncExternalStore } from "react";
import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import { Mark, Wordmark } from "@/components/brand";
import {
  Breadcrumb,
  CommandPalette,
  DateRangePicker,
  Drawer,
  Icon,
  IconButton,
  Switch,
  Tooltip,
} from "@/components/kit";
import type { Command, IconName } from "@/components/kit";
import { LanguageSwitch, ThemeSwitch } from "@/components/prefs";
import { SessionProvider, useSession } from "@/components/session";
import { ToastProvider } from "@/components/toast";
import { Button, PageHeader, cx } from "@/components/ui";
import type { BackTarget } from "@/components/ui";
import { WorkspaceProvider, useWorkspace } from "@/components/workspace/context";
import type { Key } from "@/lib/i18n/index";
import { NAV_COOKIE, prefCookie } from "@/lib/prefs";
import { roleLabel } from "@/lib/views/team";

interface NavItem {
  id: string;
  href: string;
  label: Key;
  icon: IconName;
  group: "nav.group.operate" | "nav.group.configure" | "nav.group.panel";
}

export const NAV: readonly NavItem[] = [
  {
    id: "onboarding",
    href: "/app/onboarding",
    label: "nav.onboarding",
    icon: "check",
    group: "nav.group.operate",
  },
  { id: "overview", href: "/app/overview", label: "nav.overview", icon: "grid", group: "nav.group.operate" },
  {
    id: "analytics",
    href: "/app/analytics",
    label: "analytics.nav",
    icon: "eye",
    group: "nav.group.operate",
  },
  {
    id: "endpoints",
    href: "/app/endpoints",
    label: "nav.endpoints",
    icon: "route",
    group: "nav.group.operate",
  },
  { id: "test", href: "/app/test", label: "nav.protectionTest", icon: "play", group: "nav.group.operate" },
  { id: "events", href: "/app/events", label: "nav.events", icon: "list", group: "nav.group.operate" },
  { id: "sessions", href: "/app/sessions", label: "nav.sessions", icon: "clock", group: "nav.group.operate" },
  {
    id: "waf-actions",
    href: "/app/waf-actions",
    label: "nav.wafActions",
    icon: "layers",
    group: "nav.group.operate",
  },
  { id: "alerts", href: "/app/alerts", label: "nav.alerts", icon: "alert", group: "nav.group.operate" },
  {
    id: "integrations",
    href: "/app/integrations",
    label: "nav.integrationsHub",
    icon: "plug",
    group: "nav.group.configure",
  },
  { id: "ai", href: "/app/ai", label: "nav.ai", icon: "spark", group: "nav.group.configure" },
  {
    id: "recommendations",
    href: "/app/ai/recommendations",
    label: "nav.recommendations",
    icon: "check",
    group: "nav.group.configure",
  },
  { id: "usage", href: "/app/usage", label: "nav.usage", icon: "bars", group: "nav.group.configure" },
  { id: "team", href: "/app/team", label: "nav.team", icon: "users", group: "nav.group.configure" },
  {
    id: "settings",
    href: "/app/settings",
    label: "nav.settings",
    icon: "sliders",
    group: "nav.group.configure",
  },
  {
    id: "firewalls",
    href: "/panel/integrations/firewalls",
    label: "nav.firewalls",
    icon: "wall",
    group: "nav.group.panel",
  },
  {
    id: "restrictions",
    href: "/panel/restrictions",
    label: "nav.restrictions",
    icon: "block",
    group: "nav.group.panel",
  },
];

const GROUPS = ["nav.group.operate", "nav.group.configure", "nav.group.panel"] as const;

function useCurrentNav(): NavItem | undefined {
  const pathname = usePathname();
  return NAV.filter((item) => pathname === item.href || pathname.startsWith(`${item.href}/`)).reduce<
    NavItem | undefined
  >((best, item) => (best === undefined || item.href.length > best.href.length ? item : best), undefined);
}

function NavList(props: { collapsed: boolean; prefix: string; onNavigate?: () => void }) {
  const { t } = useApp();
  const current = useCurrentNav();
  return (
    <div className="flex flex-col gap-5">
      {GROUPS.map((group) => (
        <div key={group} className="flex flex-col gap-0.5">
          <p
            className={cx(
              "px-2.5 pb-1 text-[11px] leading-4 font-semibold tracking-[0.06em] text-muted uppercase",
              props.collapsed && "sr-only",
            )}
          >
            {t(group)}
          </p>
          <ul className="flex flex-col gap-0.5">
            {NAV.filter((item) => item.group === group).map((item) => {
              const active = current?.id === item.id;
              return (
                <li key={item.id}>
                  <Link
                    href={item.href}
                    prefetch={false}
                    aria-current={active ? "page" : undefined}
                    aria-label={props.collapsed ? t(item.label) : undefined}
                    title={props.collapsed ? t(item.label) : undefined}
                    onClick={props.onNavigate}
                    className={cx(
                      "relative flex min-h-8 items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm leading-5 font-medium transition-colors",
                      props.collapsed && "mx-auto size-9 justify-center px-0",
                      active
                        ? "bg-raised text-fg before:absolute before:inset-y-1.5 before:left-0 before:w-0.5 before:rounded-full before:bg-accent"
                        : "text-muted hover:bg-raised hover:text-fg",
                    )}
                    data-testid={`${props.prefix}-${item.id}`}
                  >
                    <Icon name={item.icon} className={active ? "text-accent" : undefined} />
                    {props.collapsed ? null : <span className="truncate">{t(item.label)}</span>}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </div>
  );
}

function initials(email: string): string {
  const parts = (email.split("@")[0] ?? "").split(/[._+-]/).filter(Boolean);
  const letters =
    parts.length > 1 ? `${parts[0]?.[0] ?? ""}${parts[1]?.[0] ?? ""}` : (parts[0] ?? "").slice(0, 2);
  return letters.toLocaleUpperCase() || "?";
}

const MENU_ITEM =
  "flex min-h-8 w-full items-center gap-2.5 rounded-md px-2 text-sm font-medium text-fg transition-colors hover:bg-raised";

export function UserMenu(props: {
  email: string;
  detail: string;
  detailTestId: string;
  place: "up" | "side" | "inline" | "down";
  compact?: boolean;
  leaving: boolean;
  onSignOut: () => void;
  signOutTestId: string;
  children?: ReactNode;
}) {
  const { t } = useApp();
  const [open, setOpen] = useState(false);
  const panelId = useId();
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) {
      return;
    }
    const away = (event: PointerEvent) => {
      if (root.current && event.target instanceof Node && !root.current.contains(event.target)) {
        setOpen(false);
      }
    };
    document.getElementById(panelId)?.scrollIntoView({ block: "nearest" });
    document.addEventListener("pointerdown", away);
    return () => document.removeEventListener("pointerdown", away);
  }, [open, panelId]);

  const avatar = (
    <span
      aria-hidden="true"
      className="flex size-8 shrink-0 items-center justify-center rounded-full border border-line bg-raised text-xs font-semibold text-fg"
    >
      {initials(props.email)}
    </span>
  );

  return (
    <div
      ref={root}
      className={cx(
        "relative flex gap-1",
        props.compact ? "flex-col items-center" : "items-center",
        props.place === "inline" && "flex-wrap",
      )}
      onKeyDown={(event) => {
        if (open && event.key === "Escape") {
          event.stopPropagation();
          setOpen(false);
          trigger.current?.focus();
        }
      }}
    >
      <button
        ref={trigger}
        type="button"
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={props.compact ? t("shell.userMenu") : undefined}
        title={props.compact ? props.email : undefined}
        onClick={() => setOpen((value) => !value)}
        className={cx(
          "flex min-w-0 items-center gap-2.5 rounded-md text-left transition-colors hover:bg-raised",
          props.compact ? "size-10 justify-center" : "flex-1 p-1.5",
        )}
        data-testid="user-menu"
      >
        {avatar}
        {props.compact ? null : (
          <>
            <span className="flex min-w-0 flex-1 flex-col">
              <span className="truncate text-[13px] leading-5 font-medium text-fg" data-testid="user-email">
                {props.email}
              </span>
              {props.detail ? (
                <span className="truncate text-xs leading-4 text-muted" data-testid={props.detailTestId}>
                  {props.detail}
                </span>
              ) : null}
            </span>
            <span className="sr-only">{t("shell.userMenu")}</span>
            <Icon name="updown" className="size-3.5 text-muted" />
          </>
        )}
      </button>
      <button
        type="button"
        aria-label={t("shell.signOut")}
        title={t("shell.signOut")}
        aria-busy={props.leaving || undefined}
        onClick={props.onSignOut}
        className="inline-flex size-8 shrink-0 items-center justify-center rounded-md text-muted transition-colors hover:bg-raised hover:text-fg"
        data-testid={props.signOutTestId}
      >
        <Icon name="signout" />
      </button>
      <div
        id={panelId}
        hidden={!open}
        className={cx(
          "z-30 flex-col gap-0.5 rounded-lg border border-line bg-surface p-1.5 text-fg shadow-xl",
          open && "flex",
          props.place === "up" && "absolute right-0 bottom-full left-0 mb-2 min-w-56",
          props.place === "side" && "absolute bottom-0 left-full ml-3 w-64",
          props.place === "down" && "absolute top-full right-0 mt-2 w-64",
          props.place === "inline" && "mt-2 w-full basis-full",
        )}
        data-testid="user-menu-panel"
      >
        <div className="px-2 pt-1 pb-2">
          <p className="truncate text-[13px] leading-5 font-medium">{props.email}</p>
          {props.detail ? <p className="truncate text-xs leading-4 text-muted">{props.detail}</p> : null}
        </div>
        <div className="border-t border-line pt-1">{props.children}</div>
        <div className="flex flex-col gap-1 border-t border-line px-2 py-2">
          <p aria-hidden="true" className="text-xs font-medium text-muted">
            {t("prefs.language")}
          </p>
          <LanguageSwitch />
        </div>
        <div className="flex flex-col gap-1 px-2 pb-2">
          <p aria-hidden="true" className="text-xs font-medium text-muted">
            {t("prefs.theme")}
          </p>
          <ThemeSwitch />
        </div>
        <div className="border-t border-line pt-1">
          <button
            type="button"
            aria-busy={props.leaving || undefined}
            onClick={props.onSignOut}
            className={MENU_ITEM}
            data-testid={`menu-${props.signOutTestId}`}
          >
            <Icon name="signout" className="text-muted" />
            {t("shell.signOut")}
          </button>
        </div>
      </div>
    </div>
  );
}

export function MenuLink(props: { href: string; icon: IconName; children: ReactNode; testId: string }) {
  return (
    <Link href={props.href} prefetch={false} className={MENU_ITEM} data-testid={props.testId}>
      <Icon name={props.icon} className="text-muted" />
      {props.children}
    </Link>
  );
}

function Account(props: { place: "up" | "side" | "inline" }) {
  const { t, label } = useApp();
  const { view, org, signOut } = useSession();
  const [leaving, setLeaving] = useState(false);
  return (
    <UserMenu
      email={view.user.email}
      detail={org ? roleLabel(label, org) : ""}
      detailTestId="user-role"
      place={props.place}
      compact={props.place === "side"}
      leaving={leaving}
      onSignOut={() => {
        setLeaving(true);
        void signOut();
      }}
      signOutTestId="sign-out"
    >
      <MenuLink href="/app/settings" icon="sliders" testId="menu-settings">
        {t("nav.settings")}
      </MenuLink>
      {view.staff_role ? (
        <MenuLink href="/platform" icon="building" testId="open-platform">
          {t("platform.area")}
        </MenuLink>
      ) : null}
    </UserMenu>
  );
}

function Picker(props: {
  label: string;
  icon: IconName;
  value: string;
  onChange: (value: string) => void;
  testId: string;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <div className="relative flex min-w-0">
      <label htmlFor={id} className="sr-only">
        {props.label}
      </label>
      <Icon
        name={props.icon}
        className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-muted"
      />
      <select
        id={id}
        value={props.value}
        onChange={(event) => props.onChange(event.target.value)}
        className="h-9 w-full min-w-0 appearance-none truncate rounded-md border border-line bg-surface pr-8 pl-8 text-sm text-fg shadow-sm transition-colors hover:bg-raised lg:w-auto lg:max-w-56"
        data-testid={props.testId}
      >
        {props.children}
      </select>
      <Icon
        name="down"
        className="pointer-events-none absolute top-1/2 right-2.5 size-3.5 -translate-y-1/2 text-muted"
      />
    </div>
  );
}

function ContextBar(props: { panel: boolean }) {
  const { t, clock } = useApp();
  const { view, org, selectOrg } = useSession();
  const workspace = useWorkspace();
  return (
    <>
      {view.memberships.length === 0 ? (
        <p className="truncate text-sm text-muted">{t("shell.noOrganization")}</p>
      ) : (
        <Picker
          label={t("shell.organization")}
          icon="building"
          value={org?.organization_id ?? ""}
          onChange={selectOrg}
          testId="org-switcher"
        >
          {view.memberships.map((item) => (
            <option key={item.organization_id} value={item.organization_id}>
              {item.name}
            </option>
          ))}
        </Picker>
      )}
      {props.panel ? null : (
        <>
          <Picker
            label={t("shell.environment")}
            icon="layers"
            value={workspace.environment}
            onChange={workspace.setEnvironment}
            testId="environment-switcher"
          >
            <option value="">{t("shell.environmentAll")}</option>
            {workspace.environments.map((item) => (
              <option key={item.id} value={item.id}>
                {item.name}
              </option>
            ))}
          </Picker>
          <div className="flex min-w-0 [&>button]:w-full lg:[&>button]:w-auto">
            <DateRangePicker value={workspace.range} onChange={workspace.setRange} />
          </div>
          <div className="flex min-w-0 items-center gap-2 lg:ml-auto lg:shrink-0">
            <Switch
              checked={!workspace.paused}
              onChange={(live) => workspace.setPaused(!live)}
              label={workspace.paused ? t("shell.livePaused") : t("shell.liveOn")}
              labelClassName="min-w-0 truncate max-xl:lg:sr-only"
              testId="live-toggle"
            />
            <p
              className="tabular hidden text-xs whitespace-nowrap text-muted sm:block max-[1399px]:lg:sr-only"
              data-testid="last-updated"
            >
              {t("shell.lastUpdated", { at: clock(workspace.lastUpdated) })}
            </p>
            <Tooltip label={t("shell.timeZone")} align="end">
              {(describedBy) => (
                <button
                  type="button"
                  aria-label={t("shell.timeZoneLabel")}
                  aria-describedby={describedBy}
                  className="inline-flex size-6 items-center justify-center rounded-full text-muted hover:text-fg"
                  data-testid="time-zone-info"
                >
                  <Icon name="info" />
                </button>
              )}
            </Tooltip>
          </div>
        </>
      )}
    </>
  );
}

function quiet(): () => void {
  return () => undefined;
}

function SearchButton(props: { onOpen: () => void }) {
  const { t } = useApp();
  const mac = useSyncExternalStore(
    quiet,
    () => /mac|iphone|ipad/i.test(window.navigator.platform || window.navigator.userAgent),
    () => false,
  );
  return (
    <button
      type="button"
      onClick={props.onOpen}
      aria-haspopup="dialog"
      className="inline-flex h-9 shrink-0 items-center gap-2 rounded-md border border-line bg-surface px-2.5 text-sm text-muted shadow-sm transition-colors hover:bg-raised hover:text-fg"
      data-testid="command-open"
    >
      <Icon name="search" />
      <span className="sr-only xl:not-sr-only">{t("command.open")}</span>
      <kbd
        aria-hidden="true"
        className="hidden rounded-sm border border-line bg-raised px-1.5 font-sans text-[11px] leading-5 font-medium text-muted xl:inline"
      >
        {mac ? "⌘K" : "Ctrl K"}
      </kbd>
    </button>
  );
}

function Frame(props: { collapsed: boolean; children: ReactNode }) {
  const { t, time } = useApp();
  const router = useRouter();
  const pathname = usePathname();
  const current = useCurrentNav();
  const { org } = useSession();
  const workspace = useWorkspace();
  const [collapsed, setCollapsed] = useState(props.collapsed);
  const [menu, setMenu] = useState(false);
  const [palette, setPalette] = useState(false);
  const panel = pathname.startsWith("/panel");

  useEffect(() => {
    const listen = (event: globalThis.KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPalette(true);
      }
    };
    window.addEventListener("keydown", listen);
    return () => window.removeEventListener("keydown", listen);
  }, []);

  function toggleCollapsed() {
    const next = !collapsed;
    document.cookie = prefCookie(NAV_COOKIE, next ? "collapsed" : "", window.location.protocol === "https:");
    setCollapsed(next);
  }

  const commands: Command[] = NAV.map((item) => ({
    id: item.id,
    label: t(item.label),
    group: t(item.group),
    href: item.href,
  }));

  return (
    <div className="flex min-h-dvh">
      <a
        href="#content"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-40 focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-accent-fg"
      >
        {t("shell.skip")}
      </a>
      <aside
        className={cx(
          "sticky top-0 hidden h-dvh shrink-0 flex-col border-r border-line bg-sidebar lg:flex",
          collapsed ? "w-16" : "w-62",
        )}
        data-testid="sidebar"
        data-collapsed={collapsed ? "true" : "false"}
      >
        <div className={cx("flex h-14 shrink-0 items-center", collapsed ? "justify-center" : "px-4")}>
          <Link
            href="/app"
            prefetch={false}
            aria-label={t("shell.workspaceHome")}
            className="flex min-h-9 min-w-0 items-center rounded-md"
          >
            <Wordmark compact={collapsed} />
          </Link>
        </div>
        <nav
          aria-label={t("shell.nav")}
          className={cx("min-h-0 flex-1 overflow-y-auto pt-2 pb-4", collapsed ? "px-2" : "px-3")}
        >
          <NavList collapsed={collapsed} prefix="nav" />
        </nav>
        <div className={cx("shrink-0 border-t border-line", collapsed ? "px-2 py-3" : "p-2.5")}>
          <Account place={collapsed ? "side" : "up"} />
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="z-20 flex flex-wrap items-center gap-x-2 gap-y-2.5 border-b border-line bg-surface px-4 py-2.5 sm:px-6 lg:sticky lg:top-0 lg:h-14 lg:flex-nowrap lg:py-0">
          <IconButton
            icon="menu"
            label={t("shell.openMenu")}
            onClick={() => setMenu(true)}
            expanded={menu}
            show="mobile"
            quiet
            testId="menu-open"
          />
          <IconButton
            icon="collapse"
            label={collapsed ? t("shell.expandNav") : t("shell.collapseNav")}
            onClick={toggleCollapsed}
            pressed={collapsed}
            show="desktop"
            quiet
            testId="nav-collapse"
          />
          <Link
            href="/app"
            prefetch={false}
            aria-label={t("shell.workspaceHome")}
            className="flex shrink-0 items-center rounded-md lg:hidden"
          >
            <Mark size={26} />
          </Link>
          <p className="min-w-0 flex-1 truncate text-sm font-semibold text-fg lg:hidden">
            {current ? t(current.label) : t("shell.workspace")}
          </p>
          <span aria-hidden="true" className="hidden h-5 w-px shrink-0 bg-line lg:block" />
          <div className="order-last grid w-full min-w-0 grid-cols-2 items-center gap-2 sm:flex sm:flex-wrap lg:order-none lg:w-auto lg:flex-1 lg:flex-nowrap">
            <ContextBar panel={panel} />
          </div>
          <SearchButton onOpen={() => setPalette(true)} />
        </header>
        {workspace.disconnected ? (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-warn-bg px-4 py-2 text-sm text-fg sm:px-6"
            data-testid="disconnected"
          >
            <p className="flex items-center gap-2">
              <Icon name="alert" className="text-warn-fg" />
              {t("shell.disconnected", { at: time(workspace.lastUpdated) })}
            </p>
            <Button onClick={workspace.refresh} data-testid="disconnected-retry">
              <Icon name="refresh" />
              {t("common.retry")}
            </Button>
          </div>
        ) : null}
        <main id="content" className="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          <div key={org?.organization_id ?? "none"} className="mx-auto flex max-w-7xl flex-col gap-6">
            {props.children}
          </div>
        </main>
      </div>
      <Drawer
        open={menu}
        title={t("shell.nav")}
        onClose={() => setMenu(false)}
        side="start"
        testId="menu-drawer"
      >
        <nav aria-label={t("shell.navMobile")}>
          <NavList collapsed={false} prefix="menu" onNavigate={() => setMenu(false)} />
        </nav>
        <div className="mt-auto border-t border-line pt-3">
          <Account place="inline" />
        </div>
      </Drawer>
      <CommandPalette
        open={palette}
        onClose={() => setPalette(false)}
        commands={commands}
        onRun={(command) => router.push(command.href)}
      />
    </div>
  );
}

export function WorkspaceShell(props: { collapsed: boolean; children: ReactNode }) {
  return (
    <SessionProvider>
      <WorkspaceProvider>
        <ToastProvider>
          <Frame collapsed={props.collapsed}>{props.children}</Frame>
        </ToastProvider>
      </WorkspaceProvider>
    </SessionProvider>
  );
}

export function Screen(props: {
  crumb: Key;
  title: string;
  lead?: string;
  actions?: ReactNode;
  back?: BackTarget;
  children: ReactNode;
}) {
  const { t } = useApp();
  return (
    <>
      <div className="flex flex-col gap-2">
        {props.back ? null : (
          <Breadcrumb items={[{ label: t("shell.workspace"), href: "/app" }, { label: t(props.crumb) }]} />
        )}
        <PageHeader title={props.title} lead={props.lead} actions={props.actions} back={props.back} />
      </div>
      {props.children}
    </>
  );
}
