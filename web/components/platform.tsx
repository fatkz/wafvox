"use client";

import { useState } from "react";
import type { ReactNode } from "react";
import Link from "next/link";
import { SecondStepSetup } from "@/components/account";
import { useApp } from "@/components/app";
import { useLoad } from "@/components/hooks";
import type { LoadState } from "@/components/hooks";
import { usePathname } from "next/navigation";
import { DataTable, EmptyState, ErrorState, LoadingState, StateBadge } from "@/components/kit";
import type { Column } from "@/components/kit";
import { Brand } from "@/components/brand";
import { useReauth } from "@/components/reauth";
import { SessionProvider, useSession } from "@/components/session";
import { ToastProvider } from "@/components/toast";
import { Button, Card, Fact, Facts, Notice, PageHeader, TextField, TextLink, cx } from "@/components/ui";
import { MenuLink, UserMenu } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import type { PlatformOrganization, SupportEvent } from "@/lib/api/platform";
import {
  grantState,
  healthSections,
  searchOrganizations,
  staffProblem,
  staffState,
} from "@/lib/views/platform";

function Closed() {
  const { t } = useApp();
  const { view } = useSession();
  return (
    <Card testId="platform-none">
      <h1 className="text-xl font-semibold tracking-tight text-fg" data-testid="page-title">
        {t("platform.noneTitle")}
      </h1>
      <p className="mt-2 text-sm text-muted">{t("platform.noneLead")}</p>
      {(view.memberships ?? []).length > 0 ? (
        <p className="mt-3 text-sm">
          <TextLink href="/app">{t("site.nav.workspace")}</TextLink>
        </p>
      ) : null}
    </Card>
  );
}

function SecondStepRequired() {
  const { t } = useApp();
  return (
    <Card testId="platform-mfa">
      <h1 className="text-xl font-semibold tracking-tight text-fg" data-testid="page-title">
        {t("platform.mfaTitle")}
      </h1>
      <p className="mt-2 mb-4 max-w-2xl text-sm text-muted">{t("platform.mfaLead")}</p>
      <SecondStepSetup onDone={() => window.location.reload()} />
    </Card>
  );
}

function PlatformTab(props: { href: string; active: boolean; testId: string; children: ReactNode }) {
  return (
    <Link
      href={props.href}
      prefetch={false}
      aria-current={props.active ? "page" : undefined}
      className={cx(
        "relative inline-flex h-14 items-center px-1 text-sm font-medium transition-colors",
        props.active
          ? "text-fg after:absolute after:inset-x-0 after:bottom-0 after:h-0.5 after:rounded-full after:bg-accent"
          : "text-muted hover:text-fg",
      )}
      data-testid={props.testId}
    >
      {props.children}
    </Link>
  );
}

function Frame(props: { children: ReactNode }) {
  const { t, label } = useApp();
  const { view, signOut } = useSession();
  const pathname = usePathname();
  const [leaving, setLeaving] = useState(false);
  const state = staffState(view);
  return (
    <div className="flex min-h-dvh flex-col">
      <header className="sticky top-0 z-20 border-b border-line bg-surface">
        <div className="mx-auto flex min-h-14 w-full max-w-6xl flex-wrap items-center gap-x-6 gap-y-1 px-4 sm:px-6">
          <span className="flex min-w-0 items-center gap-3">
            <Brand />
            <span aria-hidden="true" className="h-5 w-px bg-line" />
            <span className="text-sm font-medium whitespace-nowrap text-muted">{t("platform.area")}</span>
          </span>
          {state === "ready" ? (
            <nav
              aria-label={t("platform.nav")}
              className="order-last flex w-full gap-5 sm:order-none sm:w-auto"
            >
              <PlatformTab
                href="/platform"
                active={pathname === "/platform" || pathname.startsWith("/platform/organizations")}
                testId="platform-nav-organizations"
              >
                {t("platform.organizations")}
              </PlatformTab>
              <PlatformTab
                href="/platform/health"
                active={pathname.startsWith("/platform/health")}
                testId="platform-nav-health"
              >
                {t("platform.health")}
              </PlatformTab>
            </nav>
          ) : null}
          <div className="ml-auto flex min-w-0 items-center">
            <UserMenu
              email={view.user.email}
              detail={view.staff_role ? label("staffRole", view.staff_role) : ""}
              detailTestId="platform-user"
              place="down"
              leaving={leaving}
              onSignOut={() => {
                setLeaving(true);
                void signOut();
              }}
              signOutTestId="platform-sign-out"
            >
              {(view.memberships ?? []).length > 0 ? (
                <MenuLink href="/app" icon="grid" testId="platform-workspace">
                  {t("site.nav.workspace")}
                </MenuLink>
              ) : null}
            </UserMenu>
          </div>
        </div>
      </header>
      <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-6 px-4 py-6 sm:px-6 lg:py-8">
        {state === "none" ? <Closed /> : state === "mfa" ? <SecondStepRequired /> : props.children}
      </main>
    </div>
  );
}

export function PlatformShell(props: { children: ReactNode }) {
  return (
    <SessionProvider>
      <ToastProvider>
        <Frame>{props.children}</Frame>
      </ToastProvider>
    </SessionProvider>
  );
}

function StaffView<T>(props: {
  state: LoadState<T>;
  probe: () => Promise<unknown>;
  children: (data: T) => ReactNode;
}) {
  const { t } = useApp();
  const { guard, dialog } = useReauth();
  const [busy, setBusy] = useState(false);
  const { data, error, reload } = props.state;
  if (data !== undefined) {
    return <>{props.children(data)}</>;
  }
  const problem = staffProblem(error);
  if (problem === "") {
    return <LoadingState rows={4} />;
  }
  if (problem === "none") {
    return <Closed />;
  }
  if (problem === "mfa") {
    return <SecondStepRequired />;
  }
  if (problem === "reauth") {
    return (
      <Card testId="platform-reauth">
        <h2 className="text-base font-semibold text-fg">{t("platform.reauthTitle")}</h2>
        <p className="mt-2 mb-4 max-w-2xl text-sm text-muted">{t("platform.reauthLead")}</p>
        <Button
          variant="primary"
          busy={busy}
          onClick={() => {
            setBusy(true);
            void guard(props.probe)
              .then(reload)
              .catch(() => undefined)
              .finally(() => setBusy(false));
          }}
          data-testid="platform-reauth-open"
        >
          {t("platform.reauthAction")}
        </Button>
        {dialog}
      </Card>
    );
  }
  return <ErrorState error={error} onRetry={reload} />;
}

export function PlatformOrganizations() {
  const { t, time, number, label } = useApp();
  const [search, setSearch] = useState("");
  const state = useLoad("platform-organizations", (signal) => api.platform.organizations(signal));
  const columns: Column<PlatformOrganization>[] = [
    {
      id: "name",
      header: t("platform.organization"),
      cell: (row) => (
        <span className="flex flex-col">
          <TextLink href={`/platform/organizations/${encodeURIComponent(row.id)}`} testId="platform-open">
            {row.name}
          </TextLink>
          <code className="text-xs text-muted">{row.slug}</code>
        </span>
      ),
    },
    {
      id: "status",
      header: t("connector.state"),
      cell: (row) => (
        <StateBadge state={row.status === "active" ? "allow" : "neutral"} testId="platform-status">
          {label("organizationStatus", row.status)}
        </StateBadge>
      ),
    },
    { id: "members", header: t("platform.members"), align: "end", cell: (row) => number(row.members) },
    { id: "sites", header: t("platform.sites"), align: "end", cell: (row) => number(row.sites) },
    { id: "agents", header: t("platform.agents"), align: "end", cell: (row) => number(row.agents) },
    {
      id: "created",
      header: t("platform.created"),
      cell: (row) => <span className="tabular">{time(row.created_at)}</span>,
    },
  ];
  return (
    <>
      <PageHeader title={t("platform.organizations")} lead={t("platform.organizationsLead")} />
      <StaffView state={state} probe={() => api.platform.organizations()}>
        {(items) => {
          const found = searchOrganizations(items, search);
          return (
            <>
              <div className="w-full max-w-md">
                <TextField
                  label={t("common.search")}
                  hint={t("platform.searchHint")}
                  value={search}
                  maxLength={120}
                  spellCheck={false}
                  onChange={(event) => setSearch(event.target.value)}
                  testId="platform-search"
                />
              </div>
              {found.length === 0 ? (
                <EmptyState
                  title={items.length === 0 ? t("platform.emptyTitle") : t("platform.noMatchTitle")}
                  testId="platform-empty"
                />
              ) : (
                <DataTable
                  label={t("platform.organizations")}
                  columns={columns}
                  rows={found}
                  rowKey={(row) => row.id}
                  testId="platform-organizations"
                />
              )}
              <p className="tabular text-xs text-muted" data-testid="platform-count">
                {t("platform.count", { shown: found.length, total: items.length })}
              </p>
            </>
          );
        }}
      </StaffView>
    </>
  );
}

export function PlatformHealth() {
  const { t, time, number, duration, label } = useApp();
  const state = useLoad("platform-health", (signal) => api.platform.health(signal));
  return (
    <>
      <PageHeader
        title={t("platform.health")}
        lead={t("platform.healthLead")}
        actions={
          <Button onClick={state.reload} data-testid="health-refresh">
            {t("common.refresh")}
          </Button>
        }
      />
      <StaffView state={state} probe={() => api.platform.health()}>
        {(view) => (
          <>
            <Notice tone="info" title={t("platform.healthNoteTitle")} testId="health-note">
              {t("platform.healthNote")}
            </Notice>
            <div className="grid gap-4 md:grid-cols-2" data-testid="health">
              {healthSections(view).map((section) => (
                <Card key={section.id} testId={`health-${section.id}`}>
                  <h2 className="text-base font-semibold text-fg">{label("healthSection", section.id)}</h2>
                  <p className="mt-1 text-xs text-muted">
                    {t(`healthHint.${section.id}`, {
                      window: duration(view.agents.seen_window_seconds),
                      days: view.agents.certificate_window_days,
                    })}
                  </p>
                  <dl className="mt-3 flex flex-col">
                    {section.figures.map((figure) => (
                      <div
                        key={figure.id}
                        className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 border-b border-line py-2 text-sm last:border-b-0"
                        data-testid={`health-${section.id}-${figure.id}`}
                      >
                        <dt className="text-muted">{label(`health.${section.id}`, figure.id)}</dt>
                        <dd className="flex flex-wrap items-center gap-2">
                          {figure.marked ? (
                            <StateBadge state="review" testId="health-marked">
                              {t("platform.healthMarked")}
                            </StateBadge>
                          ) : null}
                          {typeof figure.value === "number" ? (
                            <span className="tabular font-semibold text-fg">{number(figure.value)}</span>
                          ) : (
                            <code className="text-xs break-all text-fg">
                              {figure.value || t("common.none")}
                            </code>
                          )}
                        </dd>
                      </div>
                    ))}
                  </dl>
                  <p className="tabular mt-2 text-xs text-muted" data-testid="health-computed">
                    {t("platform.healthComputed", { at: time(section.computed_at) })}
                  </p>
                </Card>
              ))}
            </div>
          </>
        )}
      </StaffView>
    </>
  );
}

function CustomerEvents(props: { org: string }) {
  const { t, time, duration, label } = useApp();
  const state = useLoad(`platform-events:${props.org}`, (signal) => api.platform.events(props.org, signal));
  const columns: Column<SupportEvent>[] = [
    { id: "at", header: t("events.time"), cell: (row) => <span className="tabular">{time(row.at)}</span> },
    { id: "action", header: t("events.action"), cell: (row) => label("eventAction", row.action) },
    { id: "route", header: t("events.route"), mono: true, cell: (row) => row.route_id },
    {
      id: "reason",
      header: t("events.reason"),
      mono: true,
      cell: (row) => row.reason_code || t("common.none"),
    },
    { id: "field", header: t("events.field"), mono: true, cell: (row) => row.field || t("common.none") },
    { id: "status", header: t("events.status"), align: "end", cell: (row) => row.http_status },
    {
      id: "address",
      header: t("platform.maskedAddress"),
      mono: true,
      cell: (row) => row.client_address || t("common.none"),
    },
    { id: "version", header: t("events.version"), mono: true, cell: (row) => row.policy_version },
  ];
  if (grantState(state.data, state.error) === "missing") {
    return (
      <Notice tone="warn" title={t("platform.grantMissingTitle")} live="status" testId="grant-missing">
        {t("platform.grantMissingLead")}
      </Notice>
    );
  }
  return (
    <StaffView state={state} probe={() => api.platform.events(props.org)}>
      {(data) => (
        <>
          <Notice tone="info" title={t("platform.grantTitle")} testId="grant-active">
            <Facts>
              <Fact label={t("platform.grantId")}>
                <code className="text-xs break-all" data-testid="grant-id">
                  {data.grant_id}
                </code>
              </Fact>
              <Fact label={t("platform.grantReason")}>
                <span className="break-words" data-testid="grant-reason">
                  {data.grant.reason}
                </span>
              </Fact>
              <Fact label={t("platform.grantCreated")}>
                <span className="tabular">{time(data.grant.created_at)}</span>
              </Fact>
              <Fact label={t("platform.grantEnds")}>
                <span className="tabular" data-testid="grant-expires">
                  {time(data.grant.expires_at)}
                </span>
                <span className="block text-xs" data-testid="grant-remaining">
                  {t("platform.grantRemaining", { left: duration(data.grant.remaining_seconds) })}
                </span>
              </Fact>
              <Fact label={t("platform.grantScope")}>{t("platform.grantScopeText")}</Fact>
            </Facts>
          </Notice>
          {(data.items ?? []).length === 0 ? (
            <EmptyState title={t("events.emptyTitle")} testId="platform-events-empty" />
          ) : (
            <DataTable
              label={t("platform.customerEvents")}
              columns={columns}
              rows={data.items ?? []}
              rowKey={(row) => String(row.id)}
              testId="platform-events"
            />
          )}
        </>
      )}
    </StaffView>
  );
}

export function PlatformOrganization(props: { org: string }) {
  const { t, time, number, label } = useApp();
  const state = useLoad("platform-organizations", (signal) => api.platform.organizations(signal));
  return (
    <StaffView state={state} probe={() => api.platform.organizations()}>
      {(items) => {
        const found = items.find((item) => item.id === props.org);
        if (!found) {
          return (
            <EmptyState
              title={t("platform.unknownTitle")}
              lead={t("platform.unknownLead")}
              action={<TextLink href="/platform">{t("platform.organizations")}</TextLink>}
              testId="platform-unknown"
            />
          );
        }
        return (
          <>
            <PageHeader
              title={found.name}
              lead={t("platform.detailLead")}
              back={{ href: "/platform", label: t("platform.organizations") }}
            />
            <Card>
              <Facts>
                <Fact label={t("platform.slug")}>
                  <code className="text-xs">{found.slug}</code>
                </Fact>
                <Fact label={t("connector.state")}>{label("organizationStatus", found.status)}</Fact>
                <Fact label={t("platform.members")}>{number(found.members)}</Fact>
                <Fact label={t("platform.sites")}>{number(found.sites)}</Fact>
                <Fact label={t("platform.agents")}>{number(found.agents)}</Fact>
                <Fact label={t("platform.created")}>{time(found.created_at)}</Fact>
              </Facts>
            </Card>
            <h2 className="text-sm font-semibold text-fg">{t("platform.customerEvents")}</h2>
            <p className="max-w-3xl text-sm text-muted">{t("platform.customerEventsLead")}</p>
            <CustomerEvents org={found.id} />
          </>
        );
      }}
    </StaffView>
  );
}
