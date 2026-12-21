"use client";

import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import { Icon, StateBadge } from "@/components/kit";
import type { IconName } from "@/components/kit";
import { SiteFrame } from "@/components/site/chrome";
import { Demo } from "@/components/site/demo";
import { CodeBlock, LinkButton, TextLink, cx } from "@/components/ui";
import { CONNECTOR_PROFILES, INSTALL_COMMANDS, PLANNED_ITEMS, TRAFFIC_ENTRIES } from "@/lib/catalogue";

const FLOW = ["connect", "rules", "publish"] as const;

const TRUST = ["network", "entries", "licence", "ai"] as const;

const FEATURES: readonly {
  id: "contract" | "crs" | "rollout" | "local" | "sessions" | "analytics";
  icon: IconName;
}[] = [
  { id: "contract", icon: "route" },
  { id: "crs", icon: "list" },
  { id: "rollout", icon: "layers" },
  { id: "local", icon: "plug" },
  { id: "sessions", icon: "wall" },
  { id: "analytics", icon: "bars" },
];

function ConnectVisual() {
  return (
    <svg viewBox="0 0 240 96" aria-hidden="true" className="h-auto w-full text-muted">
      <rect x="6" y="34" width="56" height="28" rx="8" className="fill-surface stroke-line-strong" />
      <rect
        x="92"
        y="26"
        width="56"
        height="44"
        rx="8"
        className="fill-accent-soft stroke-accent"
        strokeWidth="1.5"
      />
      <rect x="178" y="34" width="56" height="28" rx="8" className="fill-surface stroke-line-strong" />
      <path d="M62 48h30M148 48h30" className="stroke-line-strong" strokeWidth="1.5" />
      <path d="M86 44l6 4-6 4M172 44l6 4-6 4" fill="none" className="stroke-line-strong" strokeWidth="1.5" />
      <path d="M108 42l6 12 6-10 6 10 6-12" fill="none" className="stroke-accent" strokeWidth="2" />
    </svg>
  );
}

function RulesVisual() {
  return (
    <svg viewBox="0 0 240 96" aria-hidden="true" className="h-auto w-full">
      <rect x="6" y="10" width="228" height="76" rx="8" className="fill-surface stroke-line-strong" />
      <path d="M6 36h228M6 61h228" className="stroke-line" />
      <rect x="18" y="19" width="40" height="8" rx="4" className="fill-line-strong" />
      <rect x="18" y="44" width="28" height="8" rx="4" className="fill-line-strong" />
      <rect x="18" y="69" width="48" height="8" rx="4" className="fill-line-strong" />
      <rect x="96" y="19" width="84" height="8" rx="4" className="fill-line" />
      <rect x="96" y="44" width="60" height="8" rx="4" className="fill-line" />
      <rect x="96" y="69" width="72" height="8" rx="4" className="fill-line" />
      <path d="M204 22l4 4 8-9" fill="none" className="stroke-chart-allow" strokeWidth="2" />
      <path d="M204 47l4 4 8-9" fill="none" className="stroke-chart-allow" strokeWidth="2" />
      <path d="M204 68l10 10M214 68l-10 10" fill="none" className="stroke-chart-block" strokeWidth="2" />
    </svg>
  );
}

function PublishVisual() {
  return (
    <svg viewBox="0 0 240 96" aria-hidden="true" className="h-auto w-full">
      <path d="M24 48h192" className="stroke-line-strong" strokeWidth="1.5" />
      <circle cx="24" cy="48" r="9" className="fill-surface stroke-line-strong" strokeWidth="1.5" />
      <circle
        cx="88"
        cy="48"
        r="9"
        className="fill-surface stroke-chart-observe"
        strokeWidth="2"
        strokeDasharray="3 3"
      />
      <circle cx="152" cy="48" r="9" className="fill-surface stroke-chart-review" strokeWidth="2" />
      <circle cx="216" cy="48" r="9" className="fill-accent stroke-accent" strokeWidth="2" />
      <path d="M211.5 48l3.5 3.5 6-7" fill="none" className="stroke-accent-fg" strokeWidth="2" />
    </svg>
  );
}

const VISUALS = { connect: ConnectVisual, rules: RulesVisual, publish: PublishVisual } as const;

function SectionHead(props: { id: string; title: string; lead?: string }) {
  return (
    <div className="flex max-w-2xl flex-col gap-3">
      <h2
        id={props.id}
        className="text-2xl leading-8 font-semibold tracking-[-0.015em] text-fg sm:text-3xl sm:leading-9"
      >
        {props.title}
      </h2>
      {props.lead ? <p className="text-base leading-7 text-muted">{props.lead}</p> : null}
    </div>
  );
}

function Panel(props: { children: ReactNode; className?: string; testId?: string }) {
  return (
    <div
      className={cx(
        "flex flex-col gap-4 rounded-xl border border-line bg-surface p-5 shadow-sm sm:p-6",
        props.className,
      )}
      data-testid={props.testId}
    >
      {props.children}
    </div>
  );
}

function PanelTitle(props: { title: string; badge: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2">
      <h3 className="text-base font-semibold text-fg">{props.title}</h3>
      {props.badge}
    </div>
  );
}

export function Home(props: { signedIn: boolean }) {
  const { t } = useApp();
  return (
    <SiteFrame signedIn={props.signedIn}>
      <section aria-labelledby="hero-title" className="relative isolate overflow-hidden">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 -z-10 bg-[linear-gradient(to_right,var(--line)_1px,transparent_1px),linear-gradient(to_bottom,var(--line)_1px,transparent_1px)] mask-[radial-gradient(ellipse_70%_60%_at_50%_0%,black_30%,transparent_75%)] bg-size-[48px_48px] opacity-60"
        />
        <div className="mx-auto flex max-w-6xl flex-col gap-12 px-4 pt-14 pb-16 sm:px-6 sm:pt-20 lg:gap-16 lg:pt-24 lg:pb-20">
          <div className="flex max-w-3xl flex-col items-start gap-6">
            <p className="rounded-full border border-line bg-surface px-3 py-1 text-xs font-medium text-muted shadow-sm">
              {t("site.hero.eyebrow")}
            </p>
            <h1
              id="hero-title"
              className="text-4xl leading-[1.1] font-semibold tracking-[-0.03em] text-balance text-fg sm:text-5xl sm:leading-[1.05] lg:text-6xl"
              data-testid="page-title"
            >
              {t("site.hero.title")}
            </h1>
            <p className="max-w-2xl text-lg leading-8 text-pretty text-muted">{t("site.hero.lead")}</p>
            <div className="flex flex-wrap gap-3 pt-2">
              <LinkButton href="/#demo" variant="primary" testId="hero-demo">
                {t("site.hero.demo")}
              </LinkButton>
              <LinkButton href="/docs" testId="hero-install">
                {t("site.hero.install")}
              </LinkButton>
            </div>
          </div>
          <div className="rounded-2xl border border-line bg-raised p-1.5 shadow-xl sm:p-2">
            <Demo />
          </div>
        </div>
      </section>

      <div className="border-y border-line bg-surface">
        <ul
          aria-label={t("site.trust.label")}
          className="mx-auto grid max-w-6xl gap-x-8 gap-y-3 px-4 py-6 sm:grid-cols-2 sm:px-6 lg:grid-cols-4"
        >
          {TRUST.map((item) => (
            <li key={item} className="flex items-center gap-2.5 text-sm font-medium text-fg">
              <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-accent-soft text-accent">
                <Icon name="check" className="size-3.5" />
              </span>
              {t(`site.trust.${item}`)}
            </li>
          ))}
        </ul>
      </div>

      <div className="mx-auto flex max-w-6xl flex-col gap-24 px-4 py-20 sm:px-6 lg:py-24">
        <section id="features" aria-labelledby="features-title" className="flex scroll-mt-24 flex-col gap-10">
          <SectionHead id="features-title" title={t("site.features.title")} lead={t("site.features.lead")} />
          <ul className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((feature) => (
              <li
                key={feature.id}
                className="flex flex-col gap-3 rounded-xl border border-line bg-surface p-5 shadow-sm"
              >
                <span className="flex size-9 items-center justify-center rounded-lg border border-line bg-raised text-accent">
                  <Icon name={feature.icon} />
                </span>
                <h3 className="text-[15px] font-semibold text-fg">
                  {t(`site.features.${feature.id}.title`)}
                </h3>
                <p className="text-sm leading-6 text-muted">{t(`site.features.${feature.id}.lead`)}</p>
              </li>
            ))}
          </ul>
        </section>

        <section id="how" aria-labelledby="how-title" className="flex scroll-mt-24 flex-col gap-10">
          <SectionHead id="how-title" title={t("site.how.title")} lead={t("site.how.lead")} />
          <ol className="grid gap-4 md:grid-cols-3" data-testid="flow-steps">
            {FLOW.map((step, index) => {
              const Visual = VISUALS[step];
              return (
                <li
                  key={step}
                  className="flex flex-col gap-4 rounded-xl border border-line bg-surface p-5 shadow-sm"
                >
                  <div className="rounded-lg border border-line bg-bg px-4 py-5">
                    <Visual />
                  </div>
                  <p className="tabular text-xs font-semibold tracking-wide text-accent uppercase">
                    {t("site.how.step", { n: index + 1 })}
                  </p>
                  <h3 className="-mt-2 text-base font-semibold text-fg">{t(`site.how.${step}.title`)}</h3>
                  <p className="text-sm leading-6 text-muted">{t(`site.how.${step}.lead`)}</p>
                </li>
              );
            })}
          </ol>
          <p className="text-sm text-fg">
            <TextLink href="/docs" testId="how-docs">
              {t("site.how.docs")}
            </TextLink>
          </p>
        </section>

        <section
          id="integrations"
          aria-labelledby="integrations-title"
          className="flex scroll-mt-24 flex-col gap-10"
        >
          <SectionHead id="integrations-title" title={t("site.integrations.title")} />
          <div className="grid items-start gap-4 lg:grid-cols-3">
            <div className="grid gap-4 lg:col-span-2" data-testid="integrations-working">
              <Panel>
                <PanelTitle
                  title={t("site.integrations.working")}
                  badge={<StateBadge state="allow">{t("site.integrations.workingBadge")}</StateBadge>}
                />
                <p className="text-sm leading-6 text-muted">{t("site.integrations.workingLead")}</p>
                <ul className="grid gap-x-6 sm:grid-cols-2">
                  {TRAFFIC_ENTRIES.map((entry) => (
                    <li
                      key={entry}
                      className="flex items-start gap-2.5 border-t border-line py-2.5 text-sm text-fg"
                    >
                      <Icon name="check" className="mt-0.5 text-ok-fg" />
                      <span>{t(`site.entry.${entry}`)}</span>
                    </li>
                  ))}
                </ul>
                <p className="flex flex-wrap gap-x-5 gap-y-1 text-sm">
                  <TextLink href="/docs/integrations/nginx">{t("docs.nav.nginx")}</TextLink>
                  <TextLink href="/docs/integrations/apache">{t("docs.nav.apache")}</TextLink>
                </p>
              </Panel>
              <Panel>
                <PanelTitle
                  title={t("site.integrations.connectors")}
                  badge={<StateBadge state="review">{t("site.integrations.connectorsBadge")}</StateBadge>}
                />
                <p className="text-sm leading-6 text-muted">{t("site.integrations.connectorsLead")}</p>
                <ul className="grid gap-x-6 sm:grid-cols-2 lg:grid-cols-3" data-testid="connector-profiles">
                  {CONNECTOR_PROFILES.map((profile) => (
                    <li key={profile.id} className="border-t border-line py-2 text-sm text-fg">
                      {profile.name}
                    </li>
                  ))}
                </ul>
              </Panel>
              <Panel>
                <PanelTitle
                  title={t("site.integrations.helm")}
                  badge={<StateBadge state="review">{t("site.integrations.helmBadge")}</StateBadge>}
                />
                <p className="text-sm leading-6 text-muted" data-testid="integrations-helm">
                  {t("site.integrations.helmLead")}{" "}
                  <code className="rounded border border-line bg-raised px-1.5 py-0.5 font-mono text-xs text-fg">
                    deploy/helm/wafvox
                  </code>
                </p>
              </Panel>
            </div>
            <Panel testId="integrations-planned">
              <PanelTitle
                title={t("site.integrations.planned")}
                badge={<StateBadge state="neutral">{t("site.planned")}</StateBadge>}
              />
              <p className="text-sm leading-6 text-muted">{t("site.integrations.plannedLead")}</p>
              <ul className="flex flex-col">
                {PLANNED_ITEMS.map((item) => (
                  <li
                    key={item}
                    className="flex items-start gap-2.5 border-t border-line py-2.5 text-sm text-fg"
                  >
                    <Icon name="clock" className="mt-0.5 text-muted" />
                    <span>{t(`site.plannedItem.${item}`)}</span>
                  </li>
                ))}
              </ul>
            </Panel>
          </div>
        </section>

        <section
          aria-labelledby="cta-title"
          className="grid items-center gap-8 rounded-2xl border border-line bg-surface p-6 shadow-sm sm:p-10 lg:grid-cols-2"
        >
          <div className="flex flex-col items-start gap-4">
            <h2
              id="cta-title"
              className="text-2xl leading-8 font-semibold tracking-[-0.015em] text-fg sm:text-3xl sm:leading-9"
            >
              {t("site.cta.title")}
            </h2>
            <p className="text-base leading-7 text-muted">{t("site.cta.lead")}</p>
            <div className="flex flex-wrap gap-3 pt-2">
              <LinkButton href="/docs" variant="primary" testId="cta-install">
                {t("site.hero.install")}
              </LinkButton>
              <LinkButton href="/open-source" testId="cta-open-source">
                {t("site.nav.openSource")}
              </LinkButton>
            </div>
          </div>
          <CodeBlock label={t("docs.install.quick")}>{INSTALL_COMMANDS}</CodeBlock>
        </section>
      </div>
    </SiteFrame>
  );
}
