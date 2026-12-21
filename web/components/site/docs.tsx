"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import { DataTable, Icon, StateBadge } from "@/components/kit";
import type { Column, IconName } from "@/components/kit";
import { SiteFrame } from "@/components/site/chrome";
import { BackLink, CodeBlock, TextLink, cx } from "@/components/ui";
import * as catalogue from "@/lib/catalogue";
import type { Key } from "@/lib/i18n/index";

const GROUPS: readonly { title: Key; pages: readonly { href: string; label: Key }[] }[] = [
  {
    title: "docs.nav.start",
    pages: [
      { href: "/docs", label: "docs.nav.install" },
      { href: "/docs/api", label: "docs.nav.api" },
    ],
  },
  {
    title: "site.nav.integrations",
    pages: [
      { href: "/docs/integrations/nginx", label: "docs.nav.nginx" },
      { href: "/docs/integrations/apache", label: "docs.nav.apache" },
    ],
  },
  { title: "site.footer.project", pages: [{ href: "/open-source", label: "site.nav.openSource" }] },
];

export function DocFrame(props: {
  signedIn: boolean;
  title: string;
  lead: string;
  back?: boolean;
  children: ReactNode;
}) {
  const { t } = useApp();
  const pathname = usePathname();
  return (
    <SiteFrame signedIn={props.signedIn}>
      <div className="mx-auto grid max-w-6xl gap-8 px-4 py-8 sm:px-6 lg:grid-cols-[13.5rem_minmax(0,1fr)] lg:gap-14 lg:py-14">
        <nav
          aria-label={t("docs.nav.label")}
          className="rounded-xl border border-line bg-surface p-2 lg:sticky lg:top-24 lg:self-start lg:border-0 lg:bg-transparent lg:p-0"
        >
          <div className="flex flex-wrap gap-1 lg:flex-col lg:gap-6">
            {GROUPS.map((group) => (
              <div key={group.title} className="contents lg:flex lg:flex-col lg:gap-1">
                <p className="hidden px-3 text-[11px] font-semibold tracking-wider text-muted uppercase lg:block">
                  {t(group.title)}
                </p>
                <ul className="contents lg:flex lg:flex-col lg:gap-0.5">
                  {group.pages.map((page) => {
                    const current = pathname === page.href;
                    return (
                      <li key={page.href}>
                        <Link
                          href={page.href}
                          prefetch={false}
                          aria-current={current ? "page" : undefined}
                          className={cx(
                            "relative flex min-h-9 items-center rounded-md px-3 text-sm font-medium",
                            current
                              ? "bg-raised text-fg lg:before:absolute lg:before:inset-y-1.5 lg:before:left-0 lg:before:w-0.5 lg:before:rounded-full lg:before:bg-accent"
                              : "text-muted hover:bg-raised hover:text-fg",
                          )}
                        >
                          {t(page.label)}
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </div>
        </nav>
        <article className="flex max-w-[72ch] min-w-0 flex-col gap-10">
          <header className="flex flex-col gap-3 border-b border-line pb-8">
            {props.back ? <BackLink href="/docs" label={t("docs.back")} testId="docs-back" /> : null}
            <h1
              className="text-3xl leading-10 font-semibold tracking-[-0.02em] text-fg sm:text-4xl sm:leading-[2.75rem]"
              data-testid="page-title"
            >
              {props.title}
            </h1>
            <p className="text-base leading-7 text-pretty text-muted sm:text-lg sm:leading-8">{props.lead}</p>
          </header>
          {props.children}
        </article>
      </div>
    </SiteFrame>
  );
}

export function Section(props: { title: string; children: ReactNode; testId?: string }) {
  return (
    <section className="flex flex-col gap-4" data-testid={props.testId}>
      <h2 className="text-xl leading-7 font-semibold tracking-[-0.01em] text-fg">{props.title}</h2>
      {props.children}
    </section>
  );
}

export function Para(props: { children: ReactNode }) {
  return <p className="text-[15px] leading-7 text-fg">{props.children}</p>;
}

function Steps(props: { items: readonly Key[]; testId?: string }) {
  const { t } = useApp();
  return (
    <ol className="flex flex-col gap-3" data-testid={props.testId}>
      {props.items.map((item, index) => (
        <li key={item} className="flex gap-3 text-[15px] leading-7 text-fg">
          <span
            aria-hidden="true"
            className="tabular mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border border-line-strong bg-surface text-xs font-semibold text-fg"
          >
            {index + 1}
          </span>
          <span className="min-w-0">{t(item)}</span>
        </li>
      ))}
    </ol>
  );
}

function Points(props: { items: readonly Key[] }) {
  const { t } = useApp();
  return (
    <ul className="flex list-disc flex-col gap-2 pl-5 text-[15px] leading-7 text-fg marker:text-muted">
      {props.items.map((item) => (
        <li key={item}>{t(item)}</li>
      ))}
    </ul>
  );
}

export function DocsHome(props: { signedIn: boolean }) {
  const { t } = useApp();
  const columns: Column<(typeof catalogue.LOCAL_ADDRESSES)[number]>[] = [
    { id: "address", header: t("docs.install.address"), mono: true, cell: (row) => row.address },
    { id: "content", header: t("docs.install.content"), cell: (row) => t(`docs.install.address.${row.key}`) },
  ];
  return (
    <DocFrame signedIn={props.signedIn} title={t("docs.install.title")} lead={t("docs.install.lead")}>
      <Section title={t("docs.install.requirements")}>
        <Points items={["docs.install.req.docker", "docs.install.req.compose", "docs.install.req.make"]} />
      </Section>
      <Section title={t("docs.install.quick")}>
        <CodeBlock label={t("docs.install.quick")}>{catalogue.INSTALL_COMMANDS}</CodeBlock>
        <Steps
          testId="docs-quick-steps"
          items={["docs.install.step.install", "docs.install.step.setup", "docs.install.step.site"]}
        />
        <Para>{t("docs.install.quickLead")}</Para>
        <DataTable
          label={t("docs.install.addresses")}
          columns={columns}
          rows={catalogue.LOCAL_ADDRESSES}
          rowKey={(row) => row.address}
        />
        <Para>{t("docs.install.guide")}</Para>
      </Section>
      <Section title={t("docs.install.admin")}>
        <Para>{t("docs.install.adminLead")}</Para>
        <CodeBlock label={t("docs.install.admin")}>{catalogue.ADMIN_COMMAND}</CodeBlock>
      </Section>
      <Section title={t("docs.install.trust")}>
        <Para>{t("docs.install.trustLead")}</Para>
        <CodeBlock label={t("docs.install.trust")}>{catalogue.TRUST_COMMAND}</CodeBlock>
      </Section>
      <Section title={t("docs.install.agent")}>
        <Para>{t("docs.install.agentLead")}</Para>
        <CodeBlock label={t("docs.install.agent")}>{catalogue.AGENT_COMMANDS}</CodeBlock>
        <Para>
          {t("docs.install.agentNext")}{" "}
          <TextLink href="/docs/integrations/nginx">{t("docs.nav.nginx")}</TextLink>
          {" · "}
          <TextLink href="/docs/integrations/apache">{t("docs.nav.apache")}</TextLink>
        </Para>
      </Section>
      <Section title={t("docs.install.stop")}>
        <CodeBlock label={t("docs.install.stop")}>{catalogue.STOP_COMMAND}</CodeBlock>
        <Para>{t("docs.install.removeLead")}</Para>
        <CodeBlock label={t("docs.install.remove")}>{catalogue.REMOVE_COMMAND}</CodeBlock>
      </Section>
      <Section title={t("docs.install.demo")} testId="docs-demo">
        <Para>{t("docs.install.demoLead")}</Para>
        <CodeBlock label={t("docs.install.demo")}>{catalogue.DEMO_COMMANDS}</CodeBlock>
      </Section>
    </DocFrame>
  );
}

function EntryDoc(props: {
  signedIn: boolean;
  entry: "nginx" | "apache";
  flow: string;
  version: string;
  upload: string;
  verify: string;
  reload: string;
}) {
  const { t } = useApp();
  const key = props.entry;
  return (
    <DocFrame signedIn={props.signedIn} title={t(`docs.${key}.title`)} lead={t(`docs.${key}.lead`)} back>
      <CodeBlock label={t("docs.entry.flow")}>{props.flow}</CodeBlock>
      <p className="flex flex-wrap items-center gap-2 text-sm text-fg">
        <StateBadge state="allow">{t("docs.entry.tested")}</StateBadge>
        <code className="text-xs">{props.version}</code>
      </p>
      <Section title={t("docs.entry.steps")}>
        <Steps
          items={[
            `docs.${key}.step1`,
            `docs.${key}.step2`,
            `docs.${key}.step3`,
            `docs.${key}.step4`,
            `docs.${key}.step5`,
          ]}
        />
      </Section>
      <Section title={t("docs.entry.forwarding")}>
        <Points
          items={[
            `docs.${key}.forward1`,
            `docs.${key}.forward2`,
            `docs.${key}.forward3`,
            "docs.entry.forwardBypass",
            "docs.entry.forwardCache",
          ]}
        />
      </Section>
      <Section title={t("docs.entry.upload")}>
        <Para>{t(`docs.${key}.uploadLead`)}</Para>
        <CodeBlock label={t("docs.entry.upload")}>{props.upload}</CodeBlock>
      </Section>
      <Section title={t("docs.entry.verify")}>
        <Para>{t("docs.entry.verifyLead")}</Para>
        <CodeBlock label={t("docs.entry.verify")}>{props.verify}</CodeBlock>
      </Section>
      <Section title={t("docs.entry.reload")}>
        <Para>{t(`docs.${key}.reloadLead`)}</Para>
        <CodeBlock label={t("docs.entry.reload")}>{props.reload}</CodeBlock>
        <Para>{t("docs.entry.rollback")}</Para>
      </Section>
      <Section title={t("docs.entry.limits")}>
        <Points items={["docs.entry.limitTcp", "docs.entry.limitUnseen", `docs.${key}.limit`]} />
      </Section>
    </DocFrame>
  );
}

export function NginxDoc(props: { signedIn: boolean }) {
  return (
    <EntryDoc
      signedIn={props.signedIn}
      entry="nginx"
      flow={catalogue.NGINX_FLOW}
      version={catalogue.NGINX_VERSION}
      upload={catalogue.NGINX_UPLOAD}
      verify={catalogue.NGINX_VERIFY}
      reload={catalogue.NGINX_RELOAD}
    />
  );
}

export function ApacheDoc(props: { signedIn: boolean }) {
  return (
    <EntryDoc
      signedIn={props.signedIn}
      entry="apache"
      flow={catalogue.APACHE_FLOW}
      version={catalogue.APACHE_VERSION}
      upload={catalogue.APACHE_UPLOAD}
      verify={catalogue.APACHE_VERIFY}
      reload={catalogue.APACHE_RELOAD}
    />
  );
}

const SUMMARY: readonly { icon: IconName; text: Key }[] = [
  { icon: "list", text: "site.trust.licence" },
  { icon: "plug", text: "site.trust.network" },
  { icon: "check", text: "site.trust.ai" },
];

export function OpenSource(props: { signedIn: boolean }) {
  const { t, product } = useApp();
  return (
    <DocFrame signedIn={props.signedIn} title={t("open.title")} lead={t("open.lead", { product })}>
      <ul className="grid gap-3 sm:grid-cols-3">
        {SUMMARY.map((item) => (
          <li
            key={item.text}
            className="flex flex-col gap-3 rounded-xl border border-line bg-surface p-4 text-sm leading-6 font-medium text-fg shadow-sm"
          >
            <span className="flex size-8 items-center justify-center rounded-lg border border-line bg-raised text-accent">
              <Icon name={item.icon} />
            </span>
            {t(item.text)}
          </li>
        ))}
      </ul>
      <Section title={t("open.licence")}>
        <Para>{t("open.licenceLead", { product })}</Para>
        <Points items={["open.licence1", "open.licence2", "open.licence3"]} />
      </Section>
      <Section title={t("open.selfHost")}>
        <Para>{t("open.selfHostLead")}</Para>
        <Para>
          <TextLink href="/docs" testId="open-install">
            {t("site.hero.install")}
          </TextLink>
        </Para>
      </Section>
      <Section title={t("open.noPlans")}>
        <Para>{t("open.noPlansLead")}</Para>
      </Section>
    </DocFrame>
  );
}
