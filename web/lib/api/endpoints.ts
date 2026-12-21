import { segment } from "./client.ts";
import type { Client } from "./client.ts";
import { createAlerts } from "./alerts.ts";
import { createAnalytics } from "./analytics.ts";
import { createConnection } from "./connection.ts";
import { createEntryDrafts } from "./entry.ts";
import { createInsight } from "./insight.ts";
import { createPlatform } from "./platform.ts";
import { createProvider } from "./provider.ts";
import { createProtection } from "./sitetest.ts";
import { createUsage } from "./usage.ts";
import type {
  DesignerMock,
  DesignerRules,
  DesignerSample,
  Discovery,
  Scope,
  Simulation,
  Agent,
  AiPage,
  AiRecommendation,
  AiSample,
  AiSettings,
  AiSettingsUpdate,
  AiStatus,
  AiTestResult,
  ApproveResult,
  AssistRequest,
  AssistResult,
  AuditEntry,
  EnrollmentCode,
  EnvironmentKind,
  EventDetail,
  EventDispute,
  EventPage,
  EventQuery,
  InvitationPreview,
  SupportGrant,
  JoinToken,
  JoinTokenCreate,
  EventSummary,
  Invitation,
  InvitationCreated,
  Member,
  Organization,
  OpenApiImport,
  PolicyDraft,
  PolicyRoute,
  PolicyTest,
  PolicyVersion,
  Probe,
  PromotePreview,
  PromoteTarget,
  UnseenList,
  BulkModeResult,
  TrySample,
  RolloutStatus,
  Simulated,
  ImpactReport,
  SiteCreate,
  SiteDetail,
  SummaryWindow,
  TestedVersion,
  VerifyMethod,
  Connector,
  ConnectorCreate,
  ConnectorUpdate,
  EnforcementStatus,
  Environment,
  HaltLevel,
  HaltResult,
  LoginResult,
  MailSettings,
  MailSettingsUpdate,
  MailTestResult,
  SetupRequest,
  SetupResult,
  SetupStatus,
  MfaResult,
  Preview,
  PreviewRequest,
  Project,
  Provider,
  ReauthResult,
  Restriction,
  RevokeResult,
  SessionView,
  Site,
  SiteChoice,
  TeamCustomRole,
  TeamEnvironment,
  TeamInvite,
  TeamMemberChange,
  TeamRoleCatalogue,
  TeamRoleInput,
  TestResult,
} from "./types.ts";

const AUTH = "/api/v1/auth";
const MANAGEMENT = "/management/v1";

export function createApi(client: Client) {
  const org = () => `/api/v1/orgs/${segment(client.organization())}`;
  const projects = () => client.request<Project[] | null>({ method: "GET", path: `${org()}/projects` });
  const environments = (project: string) =>
    client.request<Environment[] | null>({
      method: "GET",
      path: `${org()}/projects/${segment(project)}/environments`,
    });
  const sites = (environment: string) =>
    client.request<Site[] | null>({
      method: "GET",
      path: `${org()}/environments/${segment(environment)}/sites`,
    });
  const policy = (site: string) => `${org()}/sites/${segment(site)}/policy`;
  const usage = createUsage(client, org);
  const insight = createInsight(client, org);
  return {
    ...usage,
    traffic: { ...usage.traffic, markers: insight.markers, restrictions: insight.restrictions },
    sessions: insight.sessions,
    alerts: createAlerts(client, org),
    analytics: createAnalytics(client),
    platform: createPlatform(client),
    entryDrafts: createEntryDrafts(client, org),
    connection: createConnection(client, org),
    support: {
      list: async (signal?: AbortSignal) =>
        (
          await client.request<{ items: SupportGrant[] | null }>({
            method: "GET",
            path: `${org()}/support-grants`,
            signal,
          })
        ).items ?? [],
      grant: (body: { staff_email: string; reason: string; hours: number }) =>
        client.request<SupportGrant>({ method: "POST", path: `${org()}/support-grants`, body }),
      revoke: (id: string) =>
        client.request<{ id: string; revoked_at: string }>({
          method: "DELETE",
          path: `${org()}/support-grants/${segment(id)}`,
        }),
    },
    invitations: {
      lookup: (token: string, signal?: AbortSignal) =>
        client.request<InvitationPreview>({
          method: "GET",
          path: "/api/v1/invitations/lookup",
          query: { token },
          signal,
        }),
      accept: (token: string) =>
        client.request<{ organization_id: string }>({
          method: "POST",
          path: "/api/v1/invitations/accept",
          body: { token },
        }),
      register: (token: string, name: string, password: string) =>
        client.request<{ organization_id: string }>({
          method: "POST",
          path: "/api/v1/invitations/register",
          body: { token, name, password },
        }),
    },
    org: {
      get: () => client.request<Organization>({ method: "GET", path: org() }),
      members: async () =>
        (await client.request<Member[] | null>({ method: "GET", path: `${org()}/members` })) ?? [],
      removeMember: (user: string) =>
        client.request<{ removed: boolean }>({
          method: "DELETE",
          path: `${org()}/members/${segment(user)}`,
        }),
      invitations: async () =>
        (await client.request<Invitation[] | null>({ method: "GET", path: `${org()}/invitations` })) ?? [],
      revokeInvitation: (id: string) =>
        client.request<{ revoked: boolean }>({
          method: "DELETE",
          path: `${org()}/invitations/${segment(id)}`,
        }),
      audit: async (before?: number, limit = 50) =>
        (await client.request<AuditEntry[] | null>({
          method: "GET",
          path: `${org()}/audit`,
          query: { before, limit },
        })) ?? [],
    },
    mail: {
      get: (signal?: AbortSignal) =>
        client.request<MailSettings>({ method: "GET", path: `${org()}/mail`, signal }),
      save: (body: MailSettingsUpdate) =>
        client.request<MailSettings>({ method: "PUT", path: `${org()}/mail`, body }),
      remove: () => client.request<MailSettings>({ method: "DELETE", path: `${org()}/mail` }),
      test: () => client.request<MailTestResult>({ method: "POST", path: `${org()}/mail/test` }),
    },
    team: {
      roles: (signal?: AbortSignal) =>
        client.request<TeamRoleCatalogue>({ method: "GET", path: `${org()}/roles`, signal }),
      createRole: (body: TeamRoleInput) =>
        client.request<TeamCustomRole>({ method: "POST", path: `${org()}/roles`, body }),
      updateRole: (id: string, body: TeamRoleInput) =>
        client.request<TeamCustomRole>({ method: "PATCH", path: `${org()}/roles/${segment(id)}`, body }),
      deleteRole: (id: string) =>
        client.request<{ deleted: boolean }>({ method: "DELETE", path: `${org()}/roles/${segment(id)}` }),
      invite: (body: TeamInvite) =>
        client.request<InvitationCreated>({ method: "POST", path: `${org()}/invitations`, body }),
      updateMember: (user: string, body: TeamMemberChange) =>
        client.request<Member>({ method: "PATCH", path: `${org()}/members/${segment(user)}`, body }),
      async environments(): Promise<TeamEnvironment[]> {
        const perProject = await Promise.all(
          ((await projects()) ?? []).map(async (project) =>
            ((await environments(project.id)) ?? []).map((environment) => ({
              id: environment.id,
              name: environment.name,
              kind: environment.kind,
              project_id: project.id,
              project_name: project.name,
            })),
          ),
        );
        return perProject.flat();
      },
    },
    agents: {
      list: async (site?: string, signal?: AbortSignal) =>
        (await client.request<Agent[] | null>({
          method: "GET",
          path: `${org()}/agents`,
          query: { site },
          signal,
        })) ?? [],
      revoke: (agent: string, reason: string) =>
        client.request<{ id: string; status: string }>({
          method: "POST",
          path: `${org()}/agents/${segment(agent)}/revoke`,
          body: { reason },
        }),
      joinTokens: {
        list: async (site: string, signal?: AbortSignal) =>
          (await client.request<JoinToken[] | null>({
            method: "GET",
            path: `${org()}/sites/${segment(site)}/join-tokens`,
            signal,
          })) ?? [],
        create: (site: string, body: JoinTokenCreate) =>
          client.request<JoinToken & { token: string }>({
            method: "POST",
            path: `${org()}/sites/${segment(site)}/join-tokens`,
            body,
          }),
        revoke: (site: string, id: string, reason: string) =>
          client.request<{ id: string; status: string; revoked_at: string | null; already_revoked: boolean }>(
            {
              method: "POST",
              path: `${org()}/sites/${segment(site)}/join-tokens/${segment(id)}/revoke`,
              body: reason.trim() === "" ? undefined : { reason: reason.trim() },
            },
          ),
      },
    },
    setup: {
      createProject: (name: string) =>
        client.request<Project>({ method: "POST", path: `${org()}/projects`, body: { name } }),
      createEnvironment: (project: string, name: string, kind: EnvironmentKind) =>
        client.request<Environment>({
          method: "POST",
          path: `${org()}/projects/${segment(project)}/environments`,
          body: { name, kind },
        }),
      createSite: (environment: string, body: SiteCreate) =>
        client.request<SiteDetail>({
          method: "POST",
          path: `${org()}/environments/${segment(environment)}/sites`,
          body,
        }),
      site: (site: string, signal?: AbortSignal) =>
        client.request<SiteDetail>({ method: "GET", path: `${org()}/sites/${segment(site)}`, signal }),
      verify: (site: string, method: VerifyMethod) =>
        client.request<SiteDetail>({
          method: "POST",
          path: `${org()}/sites/${segment(site)}/verify`,
          body: { method },
        }),
      enrollmentCode: (site: string) =>
        client.request<EnrollmentCode>({
          method: "POST",
          path: `${org()}/sites/${segment(site)}/enrollment-codes`,
          body: {},
        }),
    },
    events: {
      list: (query: EventQuery, signal?: AbortSignal) =>
        client.request<EventPage>({
          method: "GET",
          path: `${org()}/events`,
          query: { ...query },
          signal,
        }),
      context: insight.context,
      detail: (id: number, signal?: AbortSignal) =>
        client.request<EventDetail>({
          method: "GET",
          path: `${org()}/events/${segment(String(id))}`,
          signal,
        }),
      dispute: (id: number, note: string) =>
        client.request<{ dispute: EventDispute }>({
          method: "POST",
          path: `${org()}/events/${segment(String(id))}/dispute`,
          body: { note },
        }),
      export: (body: { environment: string; from: string; to: string; format: "csv" | "ndjson" }) =>
        client.request<{ id: string; row_count: number; expires_at: string }>({
          method: "POST",
          path: `${org()}/exports`,
          body,
        }),
      summary: (window: SummaryWindow, environment?: string, signal?: AbortSignal) =>
        client.request<EventSummary>({
          method: "GET",
          path: `${org()}/events/summary`,
          query: { window, environment },
          signal,
        }),
    },
    ai: {
      settings: (signal?: AbortSignal) =>
        client.request<AiSettings>({ method: "GET", path: `${org()}/ai/settings`, signal }),
      saveSettings: (body: AiSettingsUpdate) =>
        client.request<AiSettings>({ method: "PUT", path: `${org()}/ai/settings`, body }),
      status: (signal?: AbortSignal) =>
        client.request<AiStatus>({ method: "GET", path: `${org()}/ai/status`, signal }),
      test: () => client.request<AiTestResult>({ method: "POST", path: `${org()}/ai/test` }),
      samples: (query: { state?: string; after?: string; limit?: number }, signal?: AbortSignal) =>
        client.request<AiPage<AiSample>>({ method: "GET", path: `${org()}/ai/samples`, query, signal }),
      recommendations: (query: { state?: string; after?: string; limit?: number }, signal?: AbortSignal) =>
        client.request<AiPage<AiRecommendation>>({
          method: "GET",
          path: `${org()}/ai/recommendations`,
          query,
          signal,
        }),
      feedback: (id: string, verdict: "useful" | "not_useful", note: string) =>
        client.request<AiRecommendation>({
          method: "POST",
          path: `${org()}/ai/recommendations/${segment(id)}/feedback`,
          body: { verdict, note },
        }),
      dismiss: (id: string, note: string) =>
        client.request<AiRecommendation>({
          method: "POST",
          path: `${org()}/ai/recommendations/${segment(id)}/dismiss`,
          body: { note },
        }),
      approve: (id: string) =>
        client.request<AiRecommendation>({
          method: "POST",
          path: `${org()}/ai/recommendations/${segment(id)}/approve`,
        }),
      comparison: insight.quality.comparison,
      missed: insight.quality.missed,
      ...createProvider(client, org),
    },
    protection: createProtection(client, org),
    policy: {
      draft: (site: string, signal?: AbortSignal) =>
        client.request<PolicyDraft>({ method: "GET", path: `${policy(site)}/draft`, signal }),
      learning: (site: string, revision: number, learning: boolean) =>
        client.request<PolicyDraft>({
          method: "PATCH",
          path: `${policy(site)}/draft/learning`,
          body: { revision, learning },
        }),
      putRoute: (site: string, revision: number, route: PolicyRoute) =>
        client.request<PolicyDraft>({
          method: "PUT",
          path: `${policy(site)}/draft/routes/${segment(route.id)}`,
          body: { revision, route },
        }),
      setModes: (site: string, revision: number, mode: "observe" | "enforce", routes: string[]) =>
        client.request<BulkModeResult>({
          method: "POST",
          path: `${policy(site)}/draft/modes`,
          body: { revision, mode, routes },
        }),
      trySamples: async (site: string, signal?: AbortSignal) =>
        (
          await client.request<{ items: TrySample[] | null }>({
            method: "GET",
            path: `${policy(site)}/simulate/samples`,
            signal,
          })
        ).items ?? [],
      deleteRoute: (site: string, revision: number, route: string) =>
        client.request<PolicyDraft>({
          method: "DELETE",
          path: `${policy(site)}/draft/routes/${segment(route)}`,
          body: { revision },
        }),
      assist: (site: string, body: AssistRequest) =>
        client.request<AssistResult>({ method: "POST", path: `${policy(site)}/assist/text`, body }),
      putRoutes: (site: string, revision: number, routes: PolicyRoute[]) =>
        client.request<PolicyDraft>({
          method: "POST",
          path: `${policy(site)}/draft/routes`,
          body: { revision, routes },
        }),
      simulate: async (site: string, requests: Probe[]) =>
        (
          await client.request<{ results: Simulated[] | null }>({
            method: "POST",
            path: `${policy(site)}/simulate`,
            body: { requests },
          })
        ).results ?? [],
      tests: async (site: string, signal?: AbortSignal) =>
        (await client.request<PolicyTest[] | null>({
          method: "GET",
          path: `${policy(site)}/tests`,
          signal,
        })) ?? [],
      putTest: (site: string, name: string, request: Probe, expectAction: "allow" | "block") =>
        client.request<PolicyTest>({
          method: "PUT",
          path: `${policy(site)}/tests/${segment(name)}`,
          body: { request, expect_action: expectAction },
        }),
      versions: async (site: string, signal?: AbortSignal) =>
        (await client.request<PolicyVersion[] | null>({
          method: "GET",
          path: `${policy(site)}/versions`,
          signal,
        })) ?? [],
      build: (site: string, note: string) =>
        client.request<PolicyVersion>({ method: "POST", path: `${policy(site)}/versions`, body: { note } }),
      test: (site: string, version: string) =>
        client.request<TestedVersion>({
          method: "POST",
          path: `${policy(site)}/versions/${segment(version)}/test`,
          body: {},
        }),
      observe: (site: string, version: string) =>
        client.request<PolicyVersion>({
          method: "POST",
          path: `${policy(site)}/versions/${segment(version)}/observe`,
          body: {},
        }),
      approve: (site: string, version: string) =>
        client.request<PolicyVersion>({
          method: "POST",
          path: `${policy(site)}/versions/${segment(version)}/approve`,
          body: {},
        }),
      rollout: (site: string, version: string, step: "canary" | "full") =>
        client.request<PolicyVersion>({
          method: "POST",
          path: `${policy(site)}/versions/${segment(version)}/rollout`,
          body: { step },
        }),
      cancel: (site: string, version: string) =>
        client.request<unknown>({
          method: "POST",
          path: `${policy(site)}/versions/${segment(version)}/cancel`,
          body: {},
        }),
      rollback: (site: string, reason: string) =>
        client.request<PolicyVersion>({ method: "POST", path: `${policy(site)}/rollback`, body: { reason } }),
      rolloutStatus: (site: string, signal?: AbortSignal) =>
        client.request<RolloutStatus>({ method: "GET", path: `${policy(site)}/rollout`, signal }),
      impact: (site: string, query?: { version?: string; hours?: number }, signal?: AbortSignal) =>
        client.request<ImpactReport>({ method: "GET", path: `${policy(site)}/impact`, query, signal }),
      promoteTargets: async (site: string, signal?: AbortSignal) =>
        (
          await client.request<{ items: PromoteTarget[] | null }>({
            method: "GET",
            path: `${policy(site)}/promote/targets`,
            signal,
          })
        ).items ?? [],
      promote: (
        site: string,
        body: { source?: string; target_site_id: string; apply: boolean; revision?: number },
      ) => client.request<PromotePreview>({ method: "POST", path: `${policy(site)}/promote`, body }),
      unseen: (site: string, signal?: AbortSignal) =>
        client.request<UnseenList>({ method: "GET", path: `${policy(site)}/unseen`, signal }),
      importOpenApi: (
        site: string,
        body: { document: string; mode: "observe" | "enforce"; apply: boolean; revision?: number },
      ) => client.request<OpenApiImport>({ method: "POST", path: `${policy(site)}/import/openapi`, body }),
      exportOpenApi: (site: string, version?: string) =>
        client.request<Record<string, unknown>>({
          method: "GET",
          path: `${policy(site)}/export/openapi`,
          query: { version },
        }),
    },
    installation: {
      status: (signal?: AbortSignal) =>
        client.request<SetupStatus>({ method: "GET", path: "/api/v1/setup", signal }),
      complete: (body: SetupRequest) =>
        client.request<SetupResult>({ method: "POST", path: "/api/v1/setup", body }),
    },
    auth: {
      login: (email: string, password: string) =>
        client.request<LoginResult>({ method: "POST", path: `${AUTH}/login`, body: { email, password } }),
      verifyMfa: (code: string) =>
        client.request<MfaResult>({ method: "POST", path: `${AUTH}/mfa/verify`, body: { code } }),
      session: (signal?: AbortSignal) =>
        client.request<SessionView>({ method: "GET", path: `${AUTH}/session`, signal }),
      logout: () => client.request<void>({ method: "POST", path: `${AUTH}/logout` }),
      mfaEnroll: () =>
        client.request<{ secret: string; otpauth_uri: string }>({
          method: "POST",
          path: `${AUTH}/mfa/enroll`,
        }),
      mfaActivate: (code: string) =>
        client.request<{ recovery_codes: string[] | null }>({
          method: "POST",
          path: `${AUTH}/mfa/activate`,
          body: { code: code.replaceAll(" ", "") },
        }),
      forgotPassword: (email: string) =>
        client.request<{ status: string }>({
          method: "POST",
          path: `${AUTH}/password/forgot`,
          body: { email },
        }),
      resetPassword: (token: string, password: string) =>
        client.request<{ status: string }>({
          method: "POST",
          path: `${AUTH}/password/reset`,
          body: { token, password },
        }),
      signup: (body: { email: string; name: string; password: string; organization_name: string }) =>
        client.request<{ status: string }>({ method: "POST", path: `${AUTH}/signup`, body }),
      verifyEmail: (token: string, password: string) =>
        client.request<{ status: string }>({
          method: "POST",
          path: `${AUTH}/verify-email`,
          body: { token, password },
        }),
      resendVerification: (email: string) =>
        client.request<{ status: string }>({
          method: "POST",
          path: `${AUTH}/verify-email/resend`,
          body: { email },
        }),
      reauth: (password: string, code: string) =>
        client.request<ReauthResult>({
          method: "POST",
          path: `${AUTH}/reauth`,
          body: code === "" ? { password } : { password, code },
        }),
    },
    fleet: {
      projects,
      environments,
      sites,
      async choices(): Promise<SiteChoice[]> {
        const perProject = await Promise.all(
          ((await projects()) ?? []).map(async (project) => {
            const perEnvironment = await Promise.all(
              ((await environments(project.id)) ?? []).map(async (environment) =>
                ((await sites(environment.id)) ?? []).map((site) => ({ site, project, environment })),
              ),
            );
            return perEnvironment.flat();
          }),
        );
        return perProject.flat();
      },
    },
    connectors: {
      providers: async () =>
        (
          await client.request<{ providers: Provider[] | null }>({
            method: "GET",
            path: `${MANAGEMENT}/providers`,
          })
        ).providers ?? [],
      list: async (site: string) =>
        (
          await client.request<{ connectors: Connector[] | null }>({
            method: "GET",
            path: `${MANAGEMENT}/connectors`,
            query: { site_id: site },
          })
        ).connectors ?? [],
      get: (id: string) =>
        client.request<Connector>({ method: "GET", path: `${MANAGEMENT}/connectors/${segment(id)}` }),
      create: (body: ConnectorCreate) =>
        client.request<Connector>({ method: "POST", path: `${MANAGEMENT}/connectors`, body }),
      update: (id: string, latestVersion: number, body: ConnectorUpdate) =>
        client.request<Connector>({
          method: "PATCH",
          path: `${MANAGEMENT}/connectors/${segment(id)}`,
          body,
          ifMatch: latestVersion,
        }),
      test: (id: string, version: number) =>
        client.request<TestResult>({
          method: "POST",
          path: `${MANAGEMENT}/connectors/${segment(id)}/test`,
          body: { version },
        }),
      activate: (id: string, version: number, acknowledgeNetworkWide = false) =>
        client.request<Connector>({
          method: "POST",
          path: `${MANAGEMENT}/connectors/${segment(id)}/activate`,
          body: acknowledgeNetworkWide ? { version, acknowledge_network_wide: true } : { version },
        }),
      disable: (id: string) =>
        client.request<Connector>({
          method: "POST",
          path: `${MANAGEMENT}/connectors/${segment(id)}/disable`,
        }),
      discover: (id: string, settings?: Record<string, string>) =>
        client.request<Discovery>({
          method: "POST",
          path: `${MANAGEMENT}/connectors/${segment(id)}/discover`,
          body: settings ? { settings } : {},
        }),
    },
    designer: {
      rules: () => client.request<DesignerRules>({ method: "GET", path: `${MANAGEMENT}/designer/rules` }),
      validate: (provider: string, template: unknown) =>
        client.request<{ valid: boolean; error?: string; sha256?: string }>({
          method: "POST",
          path: `${MANAGEMENT}/designer/validate`,
          body: { provider, template },
        }),
      exportTemplate: (provider: string, template: unknown) =>
        client.request<unknown>({
          method: "POST",
          path: `${MANAGEMENT}/designer/export`,
          body: { provider, template },
        }),
      importTemplate: (document: unknown) =>
        client.request<{ provider: string; template: unknown; sha256: string; verified: boolean }>({
          method: "POST",
          path: `${MANAGEMENT}/designer/import`,
          body: { document },
        }),
      diff: (beforeProvider: string, before: unknown, afterProvider: string, after: unknown) =>
        client.request<{ changes: { pointer: string; kind: string; before?: string; after?: string }[] }>({
          method: "POST",
          path: `${MANAGEMENT}/designer/diff`,
          body: { before_provider: beforeProvider, before, after_provider: afterProvider, after },
        }),
      simulate: (template: unknown, operation: string, sample: DesignerSample, mock: DesignerMock) =>
        client.request<Simulation>({
          method: "POST",
          path: `${MANAGEMENT}/designer/simulate`,
          body: { template, operation, sample, mock },
        }),
      starter: (name: string, mode: string, scope: Scope) =>
        client.request<{ template: unknown }>({
          method: "POST",
          path: `${MANAGEMENT}/designer/starter`,
          body: { name, mode, scope },
        }),
      discoveryProviders: async () =>
        (
          await client.request<{ providers: string[] | null }>({
            method: "GET",
            path: `${MANAGEMENT}/discovery/providers`,
          })
        ).providers ?? [],
    },
    restrictions: {
      preview: (body: PreviewRequest) =>
        client.request<Preview>({ method: "POST", path: `${MANAGEMENT}/restrictions/preview`, body }),
      approve: (preview: string, approvalToken: string, confirmNetworkWide = false) =>
        client.request<ApproveResult>({
          method: "POST",
          path: `${MANAGEMENT}/restrictions/${segment(preview)}/approve`,
          body: confirmNetworkWide
            ? { approval_token: approvalToken, confirm_network_wide: true }
            : { approval_token: approvalToken },
        }),
      list: async (site: string) =>
        (
          await client.request<{ restrictions: Restriction[] | null }>({
            method: "GET",
            path: `${MANAGEMENT}/restrictions`,
            query: { site_id: site },
          })
        ).restrictions ?? [],
      get: (id: string, signal?: AbortSignal) =>
        client.request<Restriction>({
          method: "GET",
          path: `${MANAGEMENT}/restrictions/${segment(id)}`,
          signal,
        }),
      revoke: (id: string, reason: string) =>
        client.request<RevokeResult>({
          method: "POST",
          path: `${MANAGEMENT}/restrictions/${segment(id)}/revoke`,
          body: { reason },
        }),
    },
    enforcement: {
      halt: (site: string, level: HaltLevel, reason: string) =>
        client.request<HaltResult>({
          method: "POST",
          path: `${MANAGEMENT}/enforcement/halt`,
          body: { site_id: site, level, reason },
        }),
      resume: (site: string, reason: string) =>
        client.request<HaltResult>({
          method: "POST",
          path: `${MANAGEMENT}/enforcement/resume`,
          body: { site_id: site, reason },
        }),
      status: (site: string, signal?: AbortSignal) =>
        client.request<EnforcementStatus>({
          method: "GET",
          path: `${MANAGEMENT}/enforcement/status`,
          query: { site_id: site },
          signal,
        }),
    },
  };
}

export type Api = ReturnType<typeof createApi>;
