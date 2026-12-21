import { api, setOrganization } from "../api/browser.ts";
import type { Membership, SetupStatus, SiteProfile } from "../api/types.ts";
import { can } from "../permissions.ts";

export const ONBOARDING = "/app/onboarding";
export const OVERVIEW = "/app/overview";
export const DEFAULT_NEXT = "/panel";

const ORG_STORE = "waf.org";
const ORIGIN = /^https?:\/\/(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$/;
const SERVER_NAME = /^[A-Za-z0-9.-]+$/;

export interface FirstRunSource {
  status: () => Promise<SetupStatus>;
  memberships: () => Promise<Membership[]>;
  sites: (organization: string) => Promise<number>;
  remembered: () => string;
}

export const browserSource: FirstRunSource = {
  status: () => api.installation.status(),
  memberships: async () => (await api.auth.session()).memberships ?? [],
  sites: async (organization) => {
    setOrganization(organization);
    return (await api.fleet.choices()).length;
  },
  remembered: () => {
    try {
      return window.localStorage.getItem(ORG_STORE) ?? "";
    } catch {
      return "";
    }
  },
};

async function withoutSite(source: FirstRunSource): Promise<boolean> {
  try {
    const memberships = await source.memberships();
    const wanted = source.remembered();
    const organization = memberships.find((item) => item.organization_id === wanted) ?? memberships[0];
    if (organization === undefined || !can(organization, "project.write")) {
      return false;
    }
    return (await source.sites(organization.organization_id)) === 0;
  } catch {
    return false;
  }
}

export async function firstRunNeeded(source: FirstRunSource = browserSource): Promise<boolean> {
  try {
    if ((await source.status()).demo !== false) {
      return false;
    }
  } catch {
    return false;
  }
  return withoutSite(source);
}

export async function landingAfterSetup(source: FirstRunSource = browserSource): Promise<string> {
  return (await firstRunNeeded(source)) ? ONBOARDING : OVERVIEW;
}

export async function landingAfterSignIn(
  next: string,
  source: FirstRunSource = browserSource,
): Promise<string> {
  if (next !== DEFAULT_NEXT) {
    return next;
  }
  try {
    if ((await source.status()).demo !== false) {
      return next;
    }
  } catch {
    return next;
  }
  return (await withoutSite(source)) ? ONBOARDING : OVERVIEW;
}

export type OriginTrust = "installation" | "system" | "ca";
export type GuideStep =
  "mode" | "token" | "agents" | "files" | "config" | "reload" | "clients" | "adapter" | "observe" | "check";
export const ENTRY_ADDRESSES: readonly string[] = ["127.0.0.1:7448", "127.0.0.1:7449"];

export function identifier(text: string): string {
  return text
    .replace(/\u0131/g, "i")
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+/, "")
    .slice(0, 39)
    .replace(/-+$/, "");
}

const LOOPBACK = /^https?:\/\/(?:(?:[a-z0-9-]+\.)*localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d{1,5})?$/i;

export function loopbackOrigin(origin: string): boolean {
  return LOOPBACK.test(origin.trim());
}

export function originKind(origin: string): "plain" | "tls" | "invalid" {
  if (!ORIGIN.test(origin)) {
    return "invalid";
  }
  return origin.startsWith("http://") ? "plain" : "tls";
}

export function confirmCommand(hostname: string): string {
  return SERVER_NAME.test(hostname) ? `make install-confirm HOST=${hostname}` : "";
}

function hostOf(origin: string): string {
  const rest = origin.slice(origin.indexOf("://") + 3);
  if (rest.startsWith("[")) {
    return rest.slice(1, rest.indexOf("]"));
  }
  return rest.split(":")[0] ?? "";
}

export function startCommands(
  site: { origin_url: string; origin_server_name: string },
  trust: OriginTrust = "installation",
): string {
  const kind = originKind(site.origin_url);
  const name = site.origin_server_name.trim();
  if (kind === "invalid" || (name !== "" && !SERVER_NAME.test(name))) {
    return "";
  }
  const settings: string[] = [];
  if (kind === "plain") {
    settings.push("ORIGIN_TRUST=plain");
  } else if (trust === "system") {
    settings.push("ORIGIN_TRUST=system");
  } else if (trust === "ca") {
    settings.push("ORIGIN_TRUST=ca", "ORIGIN_CA_FILE=/path/to/your-ca.pem");
  }
  settings.push(`ORIGIN_URL=${site.origin_url}`);
  if (kind === "tls" && name !== "" && name !== hostOf(site.origin_url)) {
    settings.push(`ORIGIN_SERVER_NAME=${name}`);
  }
  return ["sh scripts/install.sh token", `${settings.join(" ")} make install-agent`].join("\n");
}

export function entryFileCommands(kind: "nginx" | "apache"): string {
  return [
    `sh scripts/install.sh entry-files ${kind}`,
    "sudo install -d -m 0700 /etc/waf/entry",
    `sudo install -m 0600 ~/waf-entry/${kind}/* /etc/waf/entry/`,
    `rm -r ~/waf-entry/${kind}`,
  ].join("\n");
}

export function reloadCommands(kind: "nginx" | "apache"): string {
  return kind === "nginx" ? "sudo nginx -t\nsudo nginx -s reload" : "sudo httpd -t\nsudo httpd -k graceful";
}

export function suggestedAgents(
  agents: readonly { id: string; name: string }[],
  current: Record<string, string>,
): Record<string, string> {
  if (agents.some((agent) => (current[agent.id] ?? "") !== "")) {
    return current;
  }
  const ordered = [...agents].sort((a, b) => a.name.localeCompare(b.name));
  const out: Record<string, string> = {};
  ordered.forEach((agent, index) => {
    out[agent.id] = ENTRY_ADDRESSES[index] ?? "";
  });
  return out;
}

const GUIDES: Record<SiteProfile, GuideStep[]> = {
  inline: ["mode", "token", "agents", "clients", "observe", "check"],
  nginx: ["mode", "token", "agents", "files", "config", "reload", "observe", "check"],
  apache: ["mode", "token", "agents", "files", "config", "reload", "observe", "check"],
  adapter: ["mode", "token", "agents", "adapter", "observe", "check"],
};

export function guideSteps(profile: SiteProfile): GuideStep[] {
  return [...(GUIDES[profile] ?? GUIDES.inline)];
}

const ENTRIES: Record<SiteProfile, { bundled: boolean; setting: string; port: number }> = {
  inline: { bundled: true, setting: "GATEWAY_PORT", port: 7445 },
  nginx: { bundled: true, setting: "ENTRY_PORT", port: 7444 },
  apache: { bundled: false, setting: "", port: 8444 },
  adapter: { bundled: false, setting: "", port: 8445 },
};

export function placementEntry(profile: SiteProfile): { bundled: boolean; setting: string; port: number } {
  return { ...(ENTRIES[profile] ?? ENTRIES.inline) };
}

export interface LearningSteps {
  draft: (site: string) => Promise<{ revision: number }>;
  learning: (site: string, revision: number, learning: boolean) => Promise<unknown>;
  build: (site: string, note: string) => Promise<{ id: string }>;
  test: (site: string, version: string) => Promise<unknown>;
  rollout: (site: string, version: string, step: "full") => Promise<unknown>;
}

export interface LearningResult {
  saved: boolean;
  published: boolean;
  problem: unknown;
}

export async function switchLearning(
  steps: LearningSteps,
  site: string,
  learning: boolean,
  note: string,
): Promise<LearningResult> {
  try {
    const draft = await steps.draft(site);
    await steps.learning(site, draft.revision, learning);
  } catch (problem) {
    return { saved: false, published: false, problem };
  }
  try {
    const version = await steps.build(site, note);
    await steps.test(site, version.id);
    await steps.rollout(site, version.id, "full");
    return { saved: true, published: true, problem: undefined };
  } catch (problem) {
    return { saved: true, published: false, problem };
  }
}

export type PublishedMode = "none" | "learning" | "protect";
export type OnboardingStep = "site" | "agent" | "connection" | "endpoint" | "sample";

export function publishedMode(
  versions: readonly { state: string; learning?: boolean }[] | undefined,
): PublishedMode {
  const active = versions?.find((version) => version.state === "active");
  if (active === undefined) {
    return "none";
  }
  return active.learning === true ? "learning" : "protect";
}

const DEMO_STEPS: readonly OnboardingStep[] = ["site", "agent", "connection", "endpoint", "sample"];
const INSTALLED_STEPS: readonly OnboardingStep[] = ["site", "agent", "endpoint", "sample", "connection"];

export function onboardingSteps(installed: boolean): readonly OnboardingStep[] {
  return installed ? INSTALLED_STEPS : DEMO_STEPS;
}

export function placed(
  installed: boolean,
  agents: readonly { connected: boolean }[] | undefined,
  requests: number,
): boolean {
  const listed = agents ?? [];
  if (!installed) {
    return listed.length > 0;
  }
  return requests > 0 && listed.some((agent) => agent.connected);
}

export interface PublishSteps<P> {
  putTest: (site: string, name: string, request: P, expect: "allow") => Promise<unknown>;
  build: (site: string, note: string) => Promise<{ id: string }>;
  test: (site: string, version: string) => Promise<unknown>;
  rollout: (site: string, version: string, step: "full") => Promise<unknown>;
}

export async function publishFirst<P>(
  steps: PublishSteps<P>,
  site: string,
  name: string,
  request: P,
  note: string,
): Promise<{ published: boolean; problem: unknown }> {
  try {
    await steps.putTest(site, name, request, "allow");
    const version = await steps.build(site, note);
    await steps.test(site, version.id);
    await steps.rollout(site, version.id, "full");
    return { published: true, problem: undefined };
  } catch (problem) {
    return { published: false, problem };
  }
}
