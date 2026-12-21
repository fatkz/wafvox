"use client";

import { useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { useApp } from "@/components/app";
import { useLoad } from "@/components/hooks";
import { EmptyState, ErrorState, Icon, LoadingState, StateBadge } from "@/components/kit";
import { useReauth } from "@/components/reauth";
import { useSession } from "@/components/session";
import { SitePicker } from "@/components/site-picker";
import { useToast } from "@/components/toast";
import { Button, CodeBlock, ErrorNotice, Fact, Facts, FieldRow, Notice } from "@/components/ui";
import { SelectField, TextField } from "@/components/ui";
import { TextLink, cx } from "@/components/ui";
import { AssistForm, probeFor, probeLine } from "@/components/workspace/assist";
import { ResourceView, useResource } from "@/components/workspace/context";
import { ConnectionCheck, Coverage } from "@/components/workspace/coverage";
import { EntryDraft } from "@/components/workspace/entry-draft";
import { LearningChoice } from "@/components/workspace/learning";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import type { Agent, EnrollmentCode, EnvironmentKind, JoinToken, PolicyRoute } from "@/lib/api/types";
import type { Simulated } from "@/lib/api/types";
import type { SiteDetail, SiteProfile, VerifyMethod } from "@/lib/api/types";
import type { Key } from "@/lib/i18n/index";
import { can } from "@/lib/permissions";
import {
  confirmCommand,
  entryFileCommands,
  guideSteps,
  identifier,
  loopbackOrigin,
  onboardingSteps,
  originKind,
  placed,
  placementEntry,
  publishFirst,
  reloadCommands,
  startCommands,
} from "@/lib/views/first-run";
import { publishedMode } from "@/lib/views/first-run";
import type { GuideStep, OnboardingStep, OriginTrust, PublishedMode } from "@/lib/views/first-run";

type StepId = OnboardingStep;

const PROFILES: readonly SiteProfile[] = ["inline", "nginx", "apache", "adapter"];
const KINDS: readonly EnvironmentKind[] = ["test", "staging", "production"];
const PROFILE_DOCS: Record<SiteProfile, string> = {
  inline: "/docs",
  nginx: "/docs/integrations/nginx",
  apache: "/docs/integrations/apache",
  adapter: "/docs",
};
const TRUSTS: readonly OriginTrust[] = ["installation", "system", "ca"];
const SAMPLE_STORE = "waf.onboarding.sample.";

function sampleSeen(site: string): boolean {
  try {
    return window.localStorage.getItem(SAMPLE_STORE + site) === "1";
  } catch {
    return false;
  }
}

function rememberSample(site: string): void {
  try {
    window.localStorage.setItem(SAMPLE_STORE + site, "1");
  } catch {
    return;
  }
}

function Forbidden(props: { permission: Key }) {
  const { t } = useApp();
  return (
    <Notice tone="warn" title={t("onboarding.roleTitle")} testId="step-forbidden">
      {t("onboarding.roleLead", { permission: t(props.permission) })}
    </Notice>
  );
}

function SiteStep(props: { onCreated: () => void }) {
  const { t } = useApp();
  const { org } = useSession();
  const toast = useToast();
  const [form, setForm] = useState({
    project: "",
    environment: "",
    kind: "test" as EnvironmentKind,
    name: "",
    hostname: "",
    profile: "inline" as SiteProfile,
    origin: "",
    listener: "443",
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  if (!can(org, "project.write")) {
    return <Forbidden permission="onboarding.permission.site" />;
  }
  const listener = Number(form.listener.trim());
  const listenerValid =
    Number.isInteger(listener) && (listener === 443 || (listener >= 1024 && listener <= 65535));
  const siteName = identifier(form.name);
  const environmentName = identifier(form.environment);
  const loopback = loopbackOrigin(form.origin);
  const ready =
    listenerValid &&
    siteName !== "" &&
    !loopback &&
    [form.hostname, form.origin].every((value) => value.trim() !== "");
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const projects = (await api.fleet.projects()) ?? [];
      const project = projects[0] ?? (await api.setup.createProject(form.project.trim() || form.name.trim()));
      const environments = (await api.fleet.environments(project.id)) ?? [];
      const environment =
        environments[0] ??
        (await api.setup.createEnvironment(project.id, environmentName || form.kind, form.kind));
      const created = await api.setup.createSite(environment.id, {
        name: siteName,
        hostname: form.hostname.trim().toLowerCase(),
        profile: form.profile,
        origin_url: form.origin.trim(),
      });
      if (listener !== 443) {
        await api.connection.configure(created.id, { listener_port: listener });
      }
      toast("ok", t("onboarding.site.created"));
      props.onCreated();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  const set = (patch: Partial<typeof form>) => setForm((current) => ({ ...current, ...patch }));
  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4" data-testid="site-form">
      <ErrorNotice error={error} testId="site-error" />
      <fieldset className="flex flex-col gap-3" data-testid="site-application">
        <legend className="mb-1 text-sm font-semibold text-fg">{t("onboarding.site.application")}</legend>
        <p className="text-sm text-muted">{t("onboarding.site.applicationLead")}</p>
        <FieldRow gap="wide" className="md:grid-cols-2">
          <TextField
            label={t("onboarding.site.name")}
            hint={
              siteName !== "" && siteName !== form.name ? (
                <span data-testid="site-name-saved">{t("onboarding.site.savedAs", { name: siteName })}</span>
              ) : undefined
            }
            error={form.name.trim() !== "" && siteName === "" ? t("onboarding.site.nameInvalid") : undefined}
            value={form.name}
            maxLength={80}
            required
            onChange={(event) => set({ name: event.target.value })}
            testId="site-name"
          />
          <TextField
            label={t("onboarding.site.hostname")}
            hint={t("onboarding.site.hostnameHint")}
            value={form.hostname}
            maxLength={253}
            required
            autoCapitalize="none"
            spellCheck={false}
            onChange={(event) => set({ hostname: event.target.value })}
            testId="site-hostname"
          />
          <TextField
            label={t("onboarding.site.origin")}
            hint={
              <>
                {t("onboarding.site.originHint")}{" "}
                <span data-testid="site-origin-trust">{t("onboarding.site.originTrust")}</span>
              </>
            }
            error={loopback ? t("onboarding.site.originLoopback") : undefined}
            value={form.origin}
            maxLength={253}
            required
            inputMode="url"
            autoCapitalize="none"
            spellCheck={false}
            onChange={(event) => set({ origin: event.target.value })}
            testId="site-origin"
          />
        </FieldRow>
      </fieldset>
      <fieldset className="flex flex-col gap-3" data-testid="site-placement">
        <legend className="mb-1 text-sm font-semibold text-fg">{t("onboarding.site.placement")}</legend>
        <p className="text-sm text-muted">{t("onboarding.site.placementLead")}</p>
        <FieldRow gap="wide" className="md:grid-cols-2">
          <SelectField
            label={t("onboarding.site.profile")}
            hint={t(`onboarding.profileHint.${form.profile}`)}
            value={form.profile}
            onChange={(event) => set({ profile: event.target.value as SiteProfile })}
            testId="site-profile"
          >
            {PROFILES.map((profile) => (
              <option key={profile} value={profile}>
                {t(`siteProfile.${profile}`)}
              </option>
            ))}
          </SelectField>
          <TextField
            label={t("onboarding.site.listener")}
            hint={t("onboarding.site.listenerHint")}
            value={form.listener}
            maxLength={5}
            required
            inputMode="numeric"
            error={listenerValid ? undefined : t("onboarding.site.listenerInvalid")}
            onChange={(event) => set({ listener: event.target.value })}
            testId="site-listener"
          />
        </FieldRow>
        <ul
          className="grid gap-3 md:grid-cols-2"
          aria-label={t("onboarding.site.placementGuide")}
          data-testid="placement-guide"
        >
          {PROFILES.map((profile) => (
            <li
              key={profile}
              aria-current={profile === form.profile ? "true" : undefined}
              data-testid={`placement-${profile}`}
            >
              <button
                type="button"
                className={cx(
                  "flex h-full w-full flex-col gap-1 rounded-md border p-3 text-left text-sm transition-colors hover:border-accent focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
                  profile === form.profile ? "border-accent bg-surface" : "border-line",
                )}
                aria-pressed={profile === form.profile}
                onClick={() => set({ profile })}
                data-testid={`placement-pick-${profile}`}
              >
                <span className="font-medium text-fg">{t(`siteProfile.${profile}`)}</span>
                <span className="text-fg">{t(`onboarding.profileHint.${profile}`)}</span>
                <span className="text-muted">{t(`onboarding.profileWhen.${profile}`)}</span>
              </button>
            </li>
          ))}
        </ul>
      </fieldset>
      <fieldset className="flex flex-col gap-3" data-testid="site-structure">
        <legend className="mb-1 text-sm font-semibold text-fg">{t("onboarding.site.structure")}</legend>
        <p className="text-sm text-muted">{t("onboarding.site.projectHint")}</p>
        <FieldRow gap="wide" className="md:grid-cols-3">
          <TextField
            label={t("onboarding.site.project")}
            hint={t("onboarding.site.projectDefault")}
            optional
            value={form.project}
            maxLength={80}
            onChange={(event) => set({ project: event.target.value })}
            testId="site-project"
          />
          <TextField
            label={t("onboarding.site.environment")}
            hint={
              environmentName !== "" && environmentName !== form.environment
                ? t("onboarding.site.savedAs", { name: environmentName })
                : t("onboarding.site.environmentDefault")
            }
            optional
            value={form.environment}
            maxLength={80}
            onChange={(event) => set({ environment: event.target.value })}
            testId="site-environment"
          />
          <SelectField
            label={t("onboarding.site.kind")}
            hint={
              form.kind === "production" ? (
                <span data-testid="site-kind-approval">{t("onboarding.site.kindProduction")}</span>
              ) : undefined
            }
            value={form.kind}
            onChange={(event) => set({ kind: event.target.value as EnvironmentKind })}
            testId="site-kind"
          >
            {KINDS.map((kind) => (
              <option key={kind} value={kind}>
                {t(`environmentKind.${kind}`)}
              </option>
            ))}
          </SelectField>
        </FieldRow>
      </fieldset>
      <div>
        <Button type="submit" variant="primary" busy={busy} disabled={!ready} data-testid="site-submit">
          {t("onboarding.site.submit")}
        </Button>
      </div>
    </form>
  );
}

function Copyable(props: { id: string; label: string; text: string }) {
  const { t } = useApp();
  const toast = useToast();
  async function copy() {
    try {
      await navigator.clipboard.writeText(props.text);
      toast("ok", t("onboarding.guide.copied"));
    } catch {
      toast("bad", t("onboarding.guide.copyFailed"));
    }
  }
  return (
    <div className="flex flex-col gap-2" data-testid={`block-${props.id}`}>
      <CodeBlock label={props.label}>{props.text}</CodeBlock>
      <div>
        <Button onClick={() => void copy()} data-testid={`copy-${props.id}`}>
          {t("onboarding.guide.copy")}
        </Button>
      </div>
    </div>
  );
}

function LiveCheck(props: { agents: Agent[] | undefined; requests: number }) {
  const { t, number } = useApp();
  const listed = props.agents ?? [];
  const connected = listed.filter((agent) => agent.connected).length;
  const joined = listed.length > 0 && connected === listed.length;
  const requests = props.requests;
  const seen = requests > 0;
  return (
    <ul
      className="flex flex-col gap-2"
      data-testid="live-check"
      data-state={joined && seen ? "ok" : "waiting"}
    >
      <li
        className="flex flex-wrap items-center gap-2"
        data-testid="check-agents"
        data-state={joined ? "ok" : "waiting"}
      >
        <StateBadge state={joined ? "allow" : "review"}>
          {joined ? t("onboarding.done") : t("onboarding.waiting")}
        </StateBadge>
        <span>{t("onboarding.guide.checkAgents", { connected, total: listed.length })}</span>
      </li>
      <li
        className="flex flex-wrap items-center gap-2"
        data-testid="check-traffic"
        data-state={seen ? "ok" : "waiting"}
      >
        <StateBadge state={seen ? "allow" : "review"}>
          {seen ? t("onboarding.done") : t("onboarding.waiting")}
        </StateBadge>
        <span>
          {seen
            ? t("onboarding.guide.checkTraffic", { n: number(requests) })
            : t("onboarding.guide.checkTrafficNone")}
        </span>
      </li>
    </ul>
  );
}

function More(props: { id: string; children: ReactNode }) {
  const { t } = useApp();
  return (
    <details className="text-sm text-muted" data-testid={`more-${props.id}`}>
      <summary className="cursor-pointer font-medium text-link">{t("onboarding.guide.more")}</summary>
      <p className="mt-1">{props.children}</p>
    </details>
  );
}

function GuideStepItem(props: {
  id: GuideStep;
  title: string;
  text?: string;
  more?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <li data-testid={`guide-${props.id}`}>
      <div className="flex flex-col gap-3">
        <div>
          <h4 className="text-sm font-semibold text-fg">{props.title}</h4>
          {props.text === undefined ? null : <p className="mt-0.5 text-sm text-muted">{props.text}</p>}
        </div>
        {props.children}
        {props.more === undefined ? null : <More id={props.id}>{props.more}</More>}
      </div>
    </li>
  );
}

function PlacementSteps(props: {
  detail: SiteDetail;
  agents: Agent[] | undefined;
  learning: boolean;
  published: PublishedMode;
  routes: number;
  requests: number;
  onLearning: () => void;
}) {
  const { t, time } = useApp();
  const { org } = useSession();
  const { guard, dialog } = useReauth();
  const { detail } = props;
  const profile = (PROFILES as readonly string[]).includes(detail.profile)
    ? (detail.profile as SiteProfile)
    : "inline";
  const server = profile === "apache" ? "apache" : "nginx";
  const serverName = t(`entryDraft.kind.${server}`);
  const entry = placementEntry(profile);
  const plain = originKind(detail.origin_url) === "plain";
  const [trust, setTrust] = useState<OriginTrust>("installation");
  const commands = startCommands(detail, trust);
  const [token, setToken] = useState<(JoinToken & { token: string }) | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  async function create() {
    setBusy(true);
    setError(undefined);
    try {
      setToken(
        await guard(() =>
          api.agents.joinTokens.create(detail.id, {
            label: t("onboarding.place.tokenLabel"),
            expires_in_hours: 24,
            max_uses: 2,
          }),
        ),
      );
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  const steps: Record<GuideStep, ReactNode> = {
    mode: (
      <GuideStepItem
        key="mode"
        id="mode"
        title={t("onboarding.guide.mode.title")}
        text={t("onboarding.guide.mode.text")}
      >
        <LearningChoice
          site={detail.id}
          learning={props.learning}
          published={props.published}
          routes={props.routes}
          onChanged={props.onLearning}
        />
      </GuideStepItem>
    ),
    token: (
      <GuideStepItem
        key="token"
        id="token"
        title={t("onboarding.guide.token.title")}
        text={t("onboarding.place.tokenStep")}
      >
        {token === null ? (
          can(org, "org.update") && can(org, "agent.enroll") ? (
            <div>
              <Button variant="primary" busy={busy} onClick={() => void create()} data-testid="place-token">
                {t("join.create")}
              </Button>
            </div>
          ) : (
            <p className="text-sm text-muted" data-testid="place-token-role">
              {t("join.readOnly")}
            </p>
          )
        ) : (
          <div className="flex flex-col gap-3" data-testid="place-token-shown">
            <Notice tone="warn" title={t("join.tokenOnce")}>
              {t("join.tokenLead", { label: token.label, at: time(token.expires_at) })}
            </Notice>
            <Copyable id="token" label={t("join.token")} text={token.token} />
          </div>
        )}
      </GuideStepItem>
    ),
    agents: (
      <GuideStepItem
        key="agents"
        id="agents"
        title={t("onboarding.guide.agents.title")}
        text={t("onboarding.guide.agents.text", { origin: detail.origin_url })}
        more={plain ? undefined : t(`onboarding.guide.trustHint.${trust}`)}
      >
        {plain ? (
          <Notice tone="info" testId="place-plain">
            {t("onboarding.guide.trust.plain")}
          </Notice>
        ) : (
          <SelectField
            label={t("onboarding.guide.trust.label")}
            value={trust}
            onChange={(event) => setTrust(event.target.value as OriginTrust)}
            testId="place-trust"
          >
            {TRUSTS.map((item) => (
              <option key={item} value={item}>
                {t(`onboarding.guide.trust.${item}`)}
              </option>
            ))}
          </SelectField>
        )}
        {commands === "" ? null : (
          <div data-testid="place-commands">
            <Copyable id="agents" label={t("onboarding.place.commands")} text={commands} />
          </div>
        )}
      </GuideStepItem>
    ),
    files: (
      <GuideStepItem
        key="files"
        id="files"
        title={t("onboarding.guide.files.title", { server: serverName })}
        text={t("onboarding.guide.files.text", { server: serverName })}
      >
        <Copyable
          id="files"
          label={t("onboarding.guide.files.title", { server: serverName })}
          text={entryFileCommands(server)}
        />
      </GuideStepItem>
    ),
    config: (
      <GuideStepItem
        key="config"
        id="config"
        title={t("onboarding.guide.config.title", { hostname: detail.hostname })}
        text={t("onboarding.guide.config.text", { server: serverName })}
      >
        {org === null ? null : <EntryDraft org={org.organization_id} siteId={detail.id} suggest />}
      </GuideStepItem>
    ),
    reload: (
      <GuideStepItem
        key="reload"
        id="reload"
        title={t("onboarding.guide.reload.title")}
        text={t(`onboarding.guide.reload.${server}`, { file: `entry-${detail.hostname}.conf` })}
      >
        <Copyable id="reload" label={t("onboarding.guide.reload.title")} text={reloadCommands(server)} />
      </GuideStepItem>
    ),
    clients: (
      <GuideStepItem
        key="clients"
        id="clients"
        title={t("onboarding.guide.clients.title")}
        text={t("onboarding.place.entry.inline", { port: entry.port, setting: entry.setting })}
        more={t("onboarding.place.certificates")}
      />
    ),
    adapter: (
      <GuideStepItem
        key="adapter"
        id="adapter"
        title={t("onboarding.guide.adapter.title")}
        text={t("onboarding.place.entry.adapter", { port: entry.port, setting: entry.setting })}
      >
        <p className="text-sm">
          <TextLink href={PROFILE_DOCS.adapter}>{t("onboarding.agent.docs")}</TextLink>
        </p>
      </GuideStepItem>
    ),
    observe: (
      <GuideStepItem
        key="observe"
        id="observe"
        title={t("onboarding.guide.observe.title")}
        more={t("onboarding.guide.observe.text")}
      >
        <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
          <TextLink href="/app/endpoints" testId="guide-endpoints">
            {t("onboarding.endpoint.open")}
          </TextLink>
          <TextLink href="/app/events" testId="guide-events">
            {t("overview.openEvents")}
          </TextLink>
        </p>
      </GuideStepItem>
    ),
    check: (
      <GuideStepItem
        key="check"
        id="check"
        title={t("onboarding.guide.check.title")}
        text={t("onboarding.guide.check.text")}
      >
        <LiveCheck agents={props.agents} requests={props.requests} />
      </GuideStepItem>
    ),
  };
  return (
    <section
      className="flex flex-col gap-4 rounded-lg border border-line bg-bg p-4"
      aria-labelledby="placement-next-title"
      data-testid="placement-next"
      data-profile={profile}
    >
      <div>
        <h3 id="placement-next-title" className="text-sm font-semibold text-fg">
          {t("onboarding.guide.title", { name: detail.name })}
        </h3>
        <p className="mt-1 text-sm text-muted">{t("onboarding.place.lead")}</p>
      </div>
      <ErrorNotice error={error} testId="place-error" />
      <ol className="flex list-decimal flex-col gap-5 pl-5 text-sm text-fg" data-testid="guide-steps">
        {guideSteps(profile).map((id) => steps[id])}
      </ol>
      {dialog}
    </section>
  );
}

function AgentStep(props: {
  detail: SiteDetail;
  installed: boolean;
  agents: Agent[] | undefined;
  learning: boolean;
  published: PublishedMode;
  routes: number;
  requests: number;
  onLearning: () => void;
  onChanged: () => void;
}) {
  const { t, time } = useApp();
  const { org } = useSession();
  const { detail } = props;
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<unknown>(undefined);
  const [code, setCode] = useState<EnrollmentCode | null>(null);
  async function verify(method: VerifyMethod) {
    setBusy(method);
    setError(undefined);
    try {
      await api.setup.verify(detail.id, method);
      props.onChanged();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }
  async function issue() {
    setBusy("code");
    setError(undefined);
    try {
      setCode(await api.setup.enrollmentCode(detail.id));
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }
  if (!detail.verified) {
    const command = confirmCommand(detail.hostname);
    const operator = props.installed && command !== "";
    return (
      <div className="flex flex-col gap-4">
        <p className="text-sm text-muted">
          {t(operator ? "onboarding.verify.leadInstalled" : "onboarding.verify.lead")}
        </p>
        <ErrorNotice error={error} testId="verify-error" />
        {operator ? (
          <div className="flex flex-col gap-2" data-testid="verify-operator">
            <p className="text-sm text-fg">{t("onboarding.verify.operator")}</p>
            <div data-testid="verify-operator-command">
              <Copyable id="verify-operator" label={t("onboarding.verify.operatorCommand")} text={command} />
            </div>
            <div>
              <Button variant="primary" onClick={props.onChanged} data-testid="verify-recheck">
                <Icon name="refresh" />
                {t("onboarding.verify.recheck")}
              </Button>
            </div>
            <p className="mt-2 text-sm text-muted">{t("onboarding.verify.proofs")}</p>
          </div>
        ) : null}
        <Facts>
          <Fact label={t("onboarding.verify.dnsName")}>
            <code className="text-xs break-all">{detail.verification.dns_name}</code>
          </Fact>
          <Fact label={t("onboarding.verify.dnsValue")}>
            <code className="text-xs break-all">{detail.verification.dns_value}</code>
          </Fact>
          <Fact label={t("onboarding.verify.httpUrl")}>
            <code className="text-xs break-all">{detail.verification.http_url}</code>
          </Fact>
        </Facts>
        {can(org, "site.verify") ? (
          <div className="flex flex-wrap gap-2">
            <Button busy={busy === "dns_txt"} onClick={() => void verify("dns_txt")} data-testid="verify-dns">
              {t("onboarding.verify.dns")}
            </Button>
            <Button
              busy={busy === "http_file"}
              onClick={() => void verify("http_file")}
              data-testid="verify-http"
            >
              {t("onboarding.verify.http")}
            </Button>
            {props.installed ? null : (
              <Button
                variant="ghost"
                busy={busy === "local_demo"}
                onClick={() => void verify("local_demo")}
                data-testid="verify-demo"
              >
                {t("onboarding.verify.demo")}
              </Button>
            )}
          </div>
        ) : (
          <Forbidden permission="onboarding.permission.verify" />
        )}
      </div>
    );
  }
  const drafted = !props.installed;
  const enrol = (
    <>
      <ErrorNotice error={error} testId="code-error" />
      <Notice tone="info" title={t(`siteProfile.${detail.profile as SiteProfile}`)}>
        {t(`onboarding.profileHint.${detail.profile as SiteProfile}`)}{" "}
        <TextLink href={PROFILE_DOCS[detail.profile as SiteProfile] ?? "/docs"}>
          {t("onboarding.agent.docs")}
        </TextLink>
      </Notice>
      {org === null || !drafted ? null : <EntryDraft org={org.organization_id} siteId={detail.id} />}
      {code === null ? (
        can(org, "agent.enroll") ? (
          <div>
            <Button
              variant="primary"
              busy={busy === "code"}
              onClick={() => void issue()}
              data-testid="code-issue"
            >
              {t("onboarding.agent.issue")}
            </Button>
          </div>
        ) : (
          <Forbidden permission="onboarding.permission.enroll" />
        )
      ) : (
        <div className="flex flex-col gap-3" data-testid="code-shown">
          <Notice tone="warn" title={t("onboarding.agent.onceTitle")}>
            {t("onboarding.agent.onceLead", { at: time(code.expires_at) })}
          </Notice>
          <p className="text-sm text-fg">
            {t("onboarding.agent.code")}{" "}
            <code className="text-sm break-all" data-testid="enroll-code">
              {code.code}
            </code>
          </p>
          <CodeBlock label={t("onboarding.agent.command")}>
            {[
              "AGENT_CONTROL_URL=https://<control address>:8444 \\",
              `AGENT_ENROLL_CODE=${code.code} \\`,
              "agent enroll",
            ].join("\n")}
          </CodeBlock>
        </div>
      )}
    </>
  );
  if (!props.installed) {
    return (
      <div className="flex flex-col gap-4">
        <p className="text-sm text-muted">{t("onboarding.agent.lead")}</p>
        {enrol}
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-4">
      <PlacementSteps
        detail={detail}
        agents={props.agents}
        learning={props.learning}
        published={props.published}
        routes={props.routes}
        requests={props.requests}
        onLearning={props.onLearning}
      />
      <details className="text-sm" data-testid="more-single">
        <summary className="cursor-pointer font-medium text-link">
          {t("onboarding.place.singleTitle")}
        </summary>
        <div className="mt-3 flex flex-col gap-4">
          <p className="text-muted">{t("onboarding.place.single")}</p>
          {enrol}
        </div>
      </details>
    </div>
  );
}

function EndpointStep(props: { site: string; revision: number; onSaved: () => void }) {
  const { t } = useApp();
  const { org } = useSession();
  if (!can(org, "policy.write")) {
    return <Forbidden permission="onboarding.permission.policy" />;
  }
  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted">{t("onboarding.endpoint.lead")}</p>
      <AssistForm site={props.site} revision={props.revision} mode="observe" onSaved={props.onSaved} />
    </div>
  );
}

function SampleStep(props: {
  site: string;
  route: PolicyRoute;
  installed: boolean;
  onDone: () => void;
  onPublished: () => void;
}) {
  const { t, label } = useApp();
  const { org } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [result, setResult] = useState<Simulated | null>(null);
  const [publishing, setPublishing] = useState(false);
  const [published, setPublished] = useState<{ published: boolean; problem: unknown } | null>(null);
  const probe = probeFor(props.route);
  async function publish() {
    setPublishing(true);
    const outcome = await publishFirst(
      api.policy,
      props.site,
      props.route.id,
      probe,
      t("onboarding.publish.note"),
    );
    setPublished(outcome);
    setPublishing(false);
    if (outcome.published) {
      props.onPublished();
    }
  }
  async function run() {
    setBusy(true);
    setError(undefined);
    try {
      const results = await api.policy.simulate(props.site, [probe]);
      setResult(results[0] ?? null);
      rememberSample(props.site);
      props.onDone();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  const verdict = result?.draft ?? null;
  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted">{t("onboarding.sample.lead")}</p>
      <ErrorNotice error={error} testId="sample-error" />
      <CodeBlock label={t("onboarding.sample.request")}>{probeLine(probe)}</CodeBlock>
      <div>
        <Button variant="primary" busy={busy} onClick={() => void run()} data-testid="sample-run">
          {result === null ? t("onboarding.sample.run") : t("onboarding.sample.again")}
        </Button>
      </div>
      {verdict ? (
        <Facts>
          <Fact label={t("events.action")} testId="sample-action">
            <StateBadge state={verdict.action === "allow" ? "allow" : "block"}>
              {label("eventAction", verdict.action)}
            </StateBadge>
          </Fact>
          <Fact label={t("events.reason")}>
            <code className="text-xs">{verdict.reason_code || t("common.none")}</code>
          </Fact>
          <Fact label={t("events.field")}>
            <code className="text-xs">{verdict.field || t("common.none")}</code>
          </Fact>
          <Fact label={t("events.status")}>
            {verdict.client_status > 0 ? verdict.client_status : t("common.none")}
          </Fact>
        </Facts>
      ) : null}
      {props.installed && verdict?.action === "allow" && can(org, "policy.publish") ? (
        <div className="flex flex-col gap-3 border-t border-line pt-4" data-testid="sample-publish">
          <p className="text-sm text-fg">{t("onboarding.publish.lead")}</p>
          {published?.published === true ? (
            <Notice tone="ok" live="status" testId="publish-done">
              {t("onboarding.publish.done")}{" "}
              <TextLink href="/app/test" testId="publish-test">
                {t("nav.protectionTest")}
              </TextLink>
              {" · "}
              <TextLink href="/app/endpoints">{t("nav.endpoints")}</TextLink>
            </Notice>
          ) : (
            <div>
              <Button busy={publishing} onClick={() => void publish()} data-testid="publish-run">
                {t("onboarding.publish.run")}
              </Button>
            </div>
          )}
          {published !== null && !published.published ? (
            <ErrorNotice error={published.problem} testId="publish-error" />
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function StepCard(props: {
  index: number;
  id: StepId;
  installed: boolean;
  done: boolean;
  current: boolean;
  open: boolean;
  onOpen: () => void;
  onPrevious?: () => void;
  children: ReactNode;
}) {
  const { t } = useApp();
  return (
    <li
      className={cx(
        "flex flex-col gap-4 border-b border-line px-4 py-4 last:border-b-0 sm:px-5",
        props.current && "bg-surface",
      )}
      data-testid={`step-${props.id}`}
      data-done={props.done ? "true" : "false"}
      aria-current={props.current ? "step" : undefined}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-fg">
            <span className="tabular mr-2 text-muted">{props.index + 1}.</span>
            {t(
              props.installed && props.id === "agent"
                ? "onboarding.step.place"
                : `onboarding.step.${props.id}`,
            )}
          </h2>
          {props.done ? null : (
            <p className="mt-0.5 text-sm text-muted">
              {t(
                props.installed && props.id === "agent"
                  ? "onboarding.stepLead.place"
                  : props.installed && props.id === "connection"
                    ? "onboarding.stepLead.connectionInstalled"
                    : `onboarding.stepLead.${props.id}`,
              )}
            </p>
          )}
        </div>
        <div className="flex items-center gap-2">
          <StateBadge state={props.done ? "allow" : props.current ? "info" : "neutral"}>
            {props.done
              ? t("onboarding.done")
              : props.current
                ? t("onboarding.current")
                : t("onboarding.waiting")}
          </StateBadge>
          {props.open ? null : (
            <Button variant="ghost" onClick={props.onOpen} data-testid={`step-open-${props.id}`}>
              {props.done ? t("onboarding.review") : t("common.open")}
            </Button>
          )}
        </div>
      </div>
      {props.open ? props.children : null}
      {props.open && props.onPrevious ? (
        <div>
          <Button variant="ghost" onClick={props.onPrevious} data-testid={`step-previous-${props.id}`}>
            {t("onboarding.previous")}
          </Button>
        </div>
      ) : null}
    </li>
  );
}

export function Onboarding() {
  const { t } = useApp();
  const { org, site, sites, sitesLoading, sitesError, reloadSites } = useSession();
  const siteId = site?.site.id ?? null;
  const detail = useResource(siteId === null ? null : `site:${siteId}`, (signal) =>
    api.setup.site(siteId ?? "", signal),
  );
  const agents = useResource(
    siteId === null ? null : `agents:${siteId}`,
    (signal) => api.agents.list(siteId ?? "", signal),
    { live: true },
  );
  const draft = useResource(siteId === null ? null : `draft:${siteId}`, (signal) =>
    api.policy.draft(siteId ?? "", signal),
  );
  const installation = useLoad("installation", (signal) => api.installation.status(signal));
  const installed = installation.data?.demo === false;
  const traffic = useResource(
    siteId === null || !installed ? null : `first-traffic:${siteId}`,
    (signal) => {
      const to = new Date();
      to.setUTCSeconds(0, 0);
      to.setUTCMinutes(to.getUTCMinutes() + 1);
      const from = new Date(to.getTime() - 24 * 3_600_000);
      return api.traffic.summary(
        { from: from.toISOString(), to: to.toISOString(), site: siteId ?? "" },
        signal,
      );
    },
    { live: true },
  );
  const versions = useResource(siteId === null || !installed ? null : `versions:${siteId}`, (signal) =>
    api.policy.versions(siteId ?? "", signal),
  );
  const [chosen, setChosen] = useState<StepId | null>(null);
  const [sampled, setSampled] = useState<Record<string, boolean>>({});
  const [measured, setMeasured] = useState(0);

  if (org === null) {
    return (
      <Screen crumb="nav.onboarding" title={t("onboarding.title")} lead={t("onboarding.lead")}>
        <Notice tone="warn" title={t("shell.noOrganization")} testId="no-organization" />
      </Screen>
    );
  }
  const routes = draft.data?.routes ?? [];
  const firstRoute = routes[0] ?? null;
  const requests = traffic.data?.requests ?? 0;
  const steps = onboardingSteps(installed);
  const done: Record<StepId, boolean> = {
    site: siteId !== null,
    agent: placed(installed, agents.data, requests),
    connection: detail.data?.enforcement_ready === true,
    endpoint: routes.length > 0,
    sample: siteId !== null && (sampled[siteId] === true || sampleSeen(siteId)),
  };
  const current = steps.find((step) => !done[step]) ?? null;
  const open = chosen ?? current;
  const completed = steps.filter((step) => done[step]).length;

  return (
    <Screen
      crumb="nav.onboarding"
      title={t("onboarding.title")}
      lead={t("onboarding.lead")}
      actions={
        <StateBadge state={completed === steps.length ? "allow" : "info"} testId="onboarding-progress">
          {t("onboarding.progress", { done: completed, total: steps.length })}
        </StateBadge>
      }
    >
      {sitesError !== undefined ? <ErrorState error={sitesError} onRetry={reloadSites} /> : null}
      {sitesLoading || (sites === undefined && sitesError === undefined) ? (
        <LoadingState label={t("site.loading")} />
      ) : (
        <>
          {siteId !== null ? <SitePicker /> : null}
          {installed && siteId === null ? (
            <Notice tone="info" title={t("onboarding.first.title")} testId="first-run">
              {t("onboarding.first.lead")}{" "}
              <TextLink href="/app/overview" testId="first-run-leave">
                {t("onboarding.first.leave")}
              </TextLink>
            </Notice>
          ) : null}
          {completed === steps.length ? (
            <Notice
              tone="ok"
              title={t("onboarding.completeTitle")}
              live="status"
              testId="onboarding-complete"
            >
              {t("onboarding.completeLead")} <TextLink href="/app/overview">{t("nav.overview")}</TextLink>
              {" · "}
              <TextLink href="/app/test" testId="onboarding-test">
                {t("nav.protectionTest")}
              </TextLink>
            </Notice>
          ) : null}
          <ol
            aria-label={t("onboarding.steps")}
            className="rounded-lg border border-line bg-bg"
            data-testid="onboarding-steps"
          >
            {steps.map((step, index) => (
              <StepCard
                key={step}
                index={index}
                id={step}
                installed={installed}
                done={done[step]}
                current={current === step}
                open={open === step}
                onOpen={() => setChosen(step)}
                onPrevious={index > 0 ? () => setChosen(steps[index - 1] ?? null) : undefined}
              >
                {step === "site" ? (
                  siteId === null ? (
                    <SiteStep
                      onCreated={() => {
                        setChosen(null);
                        reloadSites();
                      }}
                    />
                  ) : (
                    <Facts>
                      <Fact label={t("onboarding.site.name")}>{site?.site.name}</Fact>
                      <Fact label={t("onboarding.site.hostname")}>{site?.site.hostname}</Fact>
                      <Fact label={t("onboarding.site.environment")}>{site?.environment.name}</Fact>
                    </Facts>
                  )
                ) : siteId === null ? (
                  <EmptyState title={t("onboarding.needSite")} testId="need-site" />
                ) : step === "agent" ? (
                  <ResourceView state={detail} rows={2}>
                    {(data) => (
                      <AgentStep
                        detail={data}
                        installed={installed}
                        agents={agents.data}
                        learning={draft.data?.learning === true}
                        published={publishedMode(versions.data)}
                        routes={routes.length}
                        requests={requests}
                        onLearning={() => {
                          draft.reload();
                          versions.reload();
                        }}
                        onChanged={() => {
                          detail.reload();
                          reloadSites();
                        }}
                      />
                    )}
                  </ResourceView>
                ) : step === "connection" ? (
                  <ResourceView
                    state={agents}
                    rows={2}
                    isEmpty={(data) => data.length === 0}
                    empty={<EmptyState title={t("onboarding.connection.none")} testId="no-agents" />}
                  >
                    {(data) => (
                      <div className="flex flex-col gap-3">
                        <ul className="flex flex-col gap-2" aria-label={t("integrations.agents")}>
                          {data.map((agent) => (
                            <li key={agent.id} className="flex flex-wrap items-center gap-2 text-sm text-fg">
                              <StateBadge state={agent.connected ? "allow" : "review"}>
                                {agent.connected
                                  ? t("integrations.connected")
                                  : t("integrations.notConnected")}
                              </StateBadge>
                              <span className="font-medium">{agent.name}</span>
                              <code className="text-xs text-muted">{agent.version}</code>
                            </li>
                          ))}
                        </ul>
                        <div>
                          <Button onClick={agents.reload} data-testid="connection-retest">
                            <Icon name="refresh" />
                            {t("onboarding.connection.retest")}
                          </Button>
                        </div>
                        <ConnectionCheck
                          site={siteId}
                          onFinished={() => {
                            setChosen("connection");
                            setMeasured((value) => value + 1);
                            detail.reload();
                            reloadSites();
                          }}
                          onSaved={() => setMeasured((value) => value + 1)}
                        />
                        <Coverage site={siteId} version={measured} />
                      </div>
                    )}
                  </ResourceView>
                ) : step === "endpoint" ? (
                  <ResourceView state={draft} rows={2}>
                    {(data) =>
                      firstRoute === null ? (
                        <EndpointStep
                          site={siteId}
                          revision={data.revision}
                          onSaved={() => {
                            setChosen(null);
                            draft.reload();
                          }}
                        />
                      ) : (
                        <p className="text-sm text-fg">
                          <code className="text-xs">{`${firstRoute.method} ${firstRoute.path}`}</code>{" "}
                          <TextLink href="/app/endpoints">{t("onboarding.endpoint.open")}</TextLink>
                        </p>
                      )
                    }
                  </ResourceView>
                ) : firstRoute === null ? (
                  <EmptyState title={t("onboarding.sample.needEndpoint")} testId="need-endpoint" />
                ) : (
                  <SampleStep
                    site={siteId}
                    route={firstRoute}
                    installed={installed}
                    onPublished={versions.reload}
                    onDone={() => {
                      setChosen("sample");
                      setSampled((current) => ({ ...current, [siteId]: true }));
                    }}
                  />
                )}
              </StepCard>
            ))}
          </ol>
        </>
      )}
    </Screen>
  );
}
