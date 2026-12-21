export interface Membership {
  organization_id: string;
  slug: string;
  name: string;
  role: string;
  role_name?: string;
  custom_role_id?: string | null;
  environment_id?: string | null;
  permissions?: string[] | null;
}

export interface SessionUser {
  id: string;
  email: string;
  name: string;
  mfa_enabled: boolean;
}

export interface SessionView {
  user: SessionUser;
  session: { id: string; expires_at: string; reauth_at: string | null };
  staff_role: string | null;
  memberships: Membership[];
}

export interface LoginResult {
  csrf_token: string;
  mfa_required: boolean;
}

export interface SetupStatus {
  needed: boolean;
  demo?: boolean;
  signup?: boolean;
}

export interface SetupRequest {
  setup_token: string;
  email: string;
  name: string;
  password: string;
  organization_name: string;
}

export interface SetupResult extends LoginResult {
  status: string;
}

export interface MfaResult {
  csrf_token: string;
}

export interface ReauthResult {
  reauth_at: string;
}

export interface Project {
  id: string;
  name: string;
  created_at: string;
}

export interface Environment {
  id: string;
  project_id: string;
  name: string;
  kind: string;
  created_at: string;
}

export interface Site {
  id: string;
  environment_id: string;
  name: string;
  hostname: string;
  profile: string;
  verified: boolean;
  enforcement_ready: boolean;
  created_at: string;
}

export interface SiteChoice {
  site: Site;
  project: Project;
  environment: Environment;
}

export type ConnectorMode = "dry_run" | "live";

export interface Provider {
  id: string;
  name: string;
  transport: string;
  config: string[];
  custom: boolean;
  mode: string;
  verified_live: boolean;
  status: string;
}

export interface Scope {
  environment: string;
  host: string;
  method: string;
  path: string;
}

export interface Limit {
  code: string;
  detail: string;
}

export interface Quota {
  used: number;
  limit: number;
}

export interface Capabilities {
  notify_only: boolean;
  publish_list: boolean;
  read_membership: boolean;
  block: boolean;
  remove: boolean;
  local_expiry: boolean;
  provider_expiry: boolean;
  route_scope: boolean;
  ipv4: boolean;
  ipv6: boolean;
  limits: Limit[] | null;
  permissions: string[] | null;
}

export interface Report {
  reachable: boolean;
  authorized: boolean;
  granted: string[] | null;
  missing: string[] | null;
  plan?: string;
  quota?: Quota | null;
  scope_ok: boolean;
  scope_issues: Limit[] | null;
  capabilities: Capabilities;
  checked_at: string;
}

export type VersionStatus = "draft" | "tested" | "active" | "superseded" | "failed";

export interface ConnectorVersion {
  version: number;
  mode: ConnectorMode;
  status: VersionStatus;
  network_wide?: boolean;
  scope: Scope;
  settings: Record<string, string>;
  template?: unknown;
  report: Report | null;
  tested_at: string | null;
  created_at: string;
}

export type ConnectorState = "draft" | "active" | "disabled";
export type ConnectorHealth = "unknown" | "ok" | "degraded" | "failing";

export interface Connector {
  id: string;
  site_id: string;
  environment_id: string;
  environment: string;
  slug: string;
  provider: string;
  name: string;
  region: string;
  agent_group: string;
  state: ConnectorState;
  health: ConnectorHealth;
  latest_version: number;
  active_version: number | null;
  mode: ConnectorMode;
  active_mode: ConnectorMode | null;
  network_wide?: boolean;
  scope: Scope;
  settings: Record<string, string>;
  verified_permissions: string[] | null;
  missing_permissions: string[] | null;
  plan: string;
  quota: Quota | null;
  scope_ok: boolean | null;
  tested_version: number | null;
  last_test_at: string | null;
  versions: ConnectorVersion[];
  created_at: string;
  updated_at: string;
}

export interface ConnectorCreate {
  site_id: string;
  slug: string;
  provider: string;
  name: string;
  region?: string;
  agent_group?: string;
  mode: ConnectorMode;
  scope: Scope;
  settings: Record<string, string>;
}

export interface ConnectorUpdate {
  name?: string;
  region?: string;
  agent_group?: string;
  mode?: ConnectorMode;
  scope?: Scope;
  settings?: Record<string, string>;
  template?: unknown;
}

export interface TestResult {
  connector_id: string;
  slug: string;
  version: number;
  status: VersionStatus;
  health: ConnectorHealth;
  tested_at: string;
  report: Report;
}

export interface Step {
  operation: string;
  method: string;
  url: string;
  headers?: Record<string, string> | null;
  body?: unknown;
  note?: string;
}

export interface PreviewRequest {
  site_id: string;
  address?: string;
  route_id?: string;
  event_id?: string;
  scope: Scope;
  ttl_seconds: number;
  reason: string;
  connector_ids: string[];
}

export interface PreviewTarget {
  connector_id: string;
  slug: string;
  version: number;
  provider: string;
  mode: ConnectorMode;
  network_wide?: boolean;
  applicable: boolean;
  issues: Limit[] | null;
  steps: Step[] | null;
  rollback: Step[] | null;
}

export interface Preview {
  preview_id: string;
  expires_at: string;
  approval_token: string;
  site_id: string;
  address: string;
  route_id: string;
  scope: Scope;
  ttl_seconds: number;
  reason: string;
  network_wide?: boolean;
  local: { applicable: boolean; issues: Limit[] | null };
  targets: PreviewTarget[] | null;
  summary: { targets: number; applicable: number; not_applicable: number; network_wide?: number };
  event?: { id: string; at: string; address: string; route_id: string; action: string; reason_code: string };
}

export type RestrictionState =
  "requested" | "active" | "partial" | "revoking" | "revoked" | "expired" | "failed";

export interface ApproveResult {
  restriction_id: string;
  local_id: string;
  state: RestrictionState;
  expires_at: string;
  actions: { action_id: string; connector_id: string; slug: string; provider: string }[] | null;
  rejected: { connector_id: string; slug: string; provider: string; code: string }[] | null;
}

export type TargetState =
  "pending" | "submitted" | "confirmed" | "revoking" | "revoked" | "expired" | "failed";

export type Evidence =
  "none" | "accepted" | "feed_published" | "membership_checked" | "enforcement_checked" | "removal_checked";

export interface RestrictionTarget {
  action_id: string;
  connector_id: string;
  slug: string;
  connector_version: number;
  provider: string;
  mode: ConnectorMode;
  network_wide?: boolean;
  state: TargetState;
  verification_level: Evidence;
  remote_ref: string;
  checked_at: string | null;
  expires_at: string;
  remaining_seconds: number;
  attempts: number;
  error_code: string;
  overdue: boolean;
  endpoint?: string;
}

export interface Restriction {
  id: string;
  site_id: string;
  preview_id: string;
  address: string;
  scope: Scope;
  route_id: string;
  reason: string;
  state: RestrictionState;
  network_wide?: boolean;
  local_id: string;
  expires_at: string;
  remaining_seconds: number;
  created_at: string;
  updated_at: string;
  revoke_reason: string;
  local: { state: string; starts_at: string; expires_at: string } | null;
  targets: RestrictionTarget[] | null;
  summary: {
    targets: number;
    confirmed: number;
    pending: number;
    failed: number;
    overdue: number;
    finished: number;
  };
  stale: boolean;
  stale_reason?: string;
  event_id?: string;
}

export interface RevokeResult {
  restriction_id: string;
  operation_id: string;
  state: RestrictionState;
  receipts: { action_id: string; receipt_id: string; status: string }[] | null;
}

export type HaltLevel = "adds" | "all";

export interface HaltResult {
  site_id: string;
  halted: boolean;
  level: string;
}

export interface EnforcementAlert {
  id: string;
  kind: string;
  severity: string;
  action_id: string;
  connector_id: string;
  code: string;
  at: string;
  open: boolean;
}

export interface EnforcementStatus {
  halt: "" | HaltLevel;
  reason: string;
  depth: Record<string, number> | number | null;
  oldest_age_seconds: number;
  overdue_removals: number;
  paused_connectors: string[] | null;
  alerts: EnforcementAlert[] | null;
}

export interface Organization {
  id: string;
  slug: string;
  name: string;
  status: string;
  created_at: string;
  role: string;
  role_name?: string;
  custom_role_id?: string | null;
  environment_id?: string | null;
  permissions?: string[] | null;
}

export interface Member {
  user_id: string;
  email: string;
  name: string;
  role: string;
  custom_role_id?: string | null;
  custom_role_name?: string | null;
  environment_id?: string | null;
  environment_name?: string | null;
  joined_at: string;
  mfa_enabled: boolean;
  last_sign_in_at?: string | null;
}

export interface Invitation {
  id: string;
  email: string;
  role: string;
  custom_role_id?: string | null;
  custom_role_name?: string | null;
  environment_id?: string | null;
  environment_name?: string | null;
  invited_by: string;
  created_at: string;
  expires_at: string;
}

export interface InvitationCreated {
  id: string;
  email: string;
  role: string;
  custom_role_id?: string | null;
  custom_role_name?: string | null;
  environment_id?: string | null;
  environment_name?: string | null;
  expires_at: string;
}

export interface TeamCustomRole {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  members: number;
  invitations: number;
  created_at: string;
  updated_at: string;
}

export interface TeamRoleCatalogue {
  areas: { area: string; permissions: string[] }[];
  built_in: { id: string; permissions: string[] }[];
  custom: TeamCustomRole[];
}

export interface TeamRoleInput {
  name?: string;
  description?: string;
  permissions?: string[];
}

export interface TeamInvite {
  email: string;
  role?: string;
  role_id?: string;
  environment_id?: string;
}

export interface TeamMemberChange {
  role?: string;
  role_id?: string;
  environment_id?: string | null;
}

export interface TeamEnvironment {
  id: string;
  name: string;
  kind: string;
  project_id: string;
  project_name: string;
}

export interface AuditEntry {
  id: number;
  at: string;
  actor_type: string;
  actor_id: string;
  action: string;
  target_type: string;
  target_id: string;
  summary: unknown;
  reason: string;
}

export type EnvironmentKind = "production" | "staging" | "test";
export type SiteProfile = "inline" | "nginx" | "apache" | "adapter";
export type VerifyMethod = "dns_txt" | "http_file" | "local_demo" | "operator";

export interface SiteVerification {
  method: string;
  dns_name: string;
  dns_value: string;
  http_url: string;
}

export interface SiteDetail extends Site {
  origin_url: string;
  origin_server_name: string;
  verified_at: string | null;
  verification: SiteVerification;
}

export interface SiteCreate {
  name: string;
  hostname: string;
  profile: SiteProfile;
  origin_url: string;
  origin_server_name?: string;
}

export interface EnrollmentCode {
  code: string;
  expires_at: string;
}

export interface AgentCertificate {
  serial: string;
  not_after: string;
  revoked: boolean;
}

export interface Agent {
  id: string;
  site_id: string;
  name: string;
  status: string;
  version: string;
  policy_version: string;
  health: string;
  enrolled_at: string;
  last_seen_at: string | null;
  certificate: AgentCertificate | null;
  connected: boolean;
  inactive?: boolean;
  origin?: { kind: string; join_token_id: string | null; label: string | null };
}

export interface JoinToken {
  id: string;
  site_id: string;
  label: string;
  status: string;
  created_at: string;
  created_by: string;
  expires_at: string;
  max_uses: number | null;
  uses: number;
  last_used_at: string | null;
  refused_attempts: number;
  last_refused_at: string | null;
  revoked_at: string | null;
}

export interface JoinTokenCreate {
  label: string;
  expires_in_hours: number;
  max_uses?: number;
}

export interface SupportGrant {
  id: string;
  staff_user_id: string;
  granted_by: string;
  reason: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
  active: boolean;
}

export interface InvitationPreview {
  organization_name: string;
  email: string;
  role: string;
  role_name?: string;
  environment_name?: string | null;
}

export type EventAction = "allow" | "block" | "rate_limit";

export interface SecurityEvent {
  id: number;
  environment_id: string;
  site_id: string;
  agent_id: string;
  request_id: string;
  decision_id: string;
  route_id: string;
  policy_version: string;
  mode: string;
  action: string;
  would_action: string;
  origin: string;
  severity: string;
  reason_code: string;
  rule_id: string;
  field: string;
  http_status: number;
  client_address: string;
  session_ref: string;
  subject_ref: string;
  at: string;
  received_at: string;
}

export interface EventDispute {
  note: string;
  by: string;
  at: string;
}

export interface EventDetail {
  event: SecurityEvent;
  dispute: EventDispute | null;
}

export interface EventQuery {
  environment?: string;
  site?: string;
  route_id?: string;
  action?: string;
  reason?: string;
  origin?: string;
  session_ref?: string;
  subject_ref?: string;
  client_address?: string;
  from?: string;
  to?: string;
  before?: string;
  limit?: number;
}

export interface EventPage {
  items: SecurityEvent[] | null;
  next_before: number | null;
}

export type SummaryWindow = "15m" | "1h" | "24h";

export interface EventSummary {
  window: string;
  from: string;
  to: string;
  total: number;
  by_action: Record<string, number>;
  by_origin: Record<string, number>;
  top_routes: { route_id: string; total: number; blocked: number }[] | null;
  generated_at: string;
  cached: boolean;
}

export interface PolicyParam {
  name: string;
  type: string;
  required: boolean;
  multi: boolean;
  min_length?: number;
  max_length?: number;
  minimum?: number;
  maximum?: number;
  enum?: string[];
  pattern?: string;
  deny?: string[];
  purpose?: string;
  review?: boolean;
}

export interface PolicyRoute {
  id: string;
  method: string;
  path: string;
  mode: string;
  description?: string;
  session?: string;
  stream?: string;
  path_params?: PolicyParam[];
  query: PolicyParam[] | null;
  additional_query: string;
  headers?: PolicyParam[];
  body?: {
    kind: string;
    max_bytes: number;
    required: boolean;
    additional: string;
    fields: PolicyParam[] | null;
  };
  response?: { fields: string[] | null; canary_digests?: string[]; secrets?: boolean };
  rate_limit?: { requests: number; window_seconds: number; key: string } | null;
}

export interface OpenApiIssue {
  pointer: string;
  code: string;
  detail: string;
}

export interface OpenApiImport {
  title: string;
  version: string;
  format: "openapi" | "swagger";
  format_version: string;
  routes: PolicyRoute[] | null;
  unsupported: OpenApiIssue[] | null;
  conflicts: OpenApiIssue[] | null;
  truncated: boolean;
  applied: boolean;
  added: string[] | null;
  revision: number;
}

export interface PromoteRouteChange {
  id: string;
  method: string;
  path: string;
  changes?: string[];
}

export interface PromoteEnd {
  site_id: string;
  environment_id: string;
  environment_kind: string;
  hostname: string;
  version?: string;
  revision?: number;
}

export interface PromotePreview {
  source: PromoteEnd;
  target: PromoteEnd;
  diff: {
    added: PromoteRouteChange[];
    changed: PromoteRouteChange[];
    removed: PromoteRouteChange[];
    unchanged: number;
    settings: { name: string; from: number; to: number }[];
  };
  applied: boolean;
  draft?: PolicyDraft;
}

export interface PromoteTarget {
  site_id: string;
  hostname: string;
  environment_id: string;
  environment_name: string;
  environment_kind: string;
  project_name: string;
  same_hostname: boolean;
}

export interface UnseenSuggestion {
  method: string;
  path: string;
  hits: number;
  templates: number;
  wide: boolean;
  notes: string[];
  route: PolicyRoute;
  covered: boolean;
}

export interface UnseenList {
  window_days: number;
  templates: number;
  items: UnseenSuggestion[];
  dropped: number;
  overflow: number;
  skipped: number;
  since: string | null;
}

export interface PolicyDraft {
  revision: number;
  routes: PolicyRoute[] | null;
  paranoia: number;
  anomaly_threshold: number;
  learning?: boolean;
  updated_at: string | null;
  updated_by: string | null;
}

export interface PolicyVersion {
  id: string;
  serial: number;
  label: string;
  state: string;
  source: string;
  note: string;
  created_by: string;
  created_at: string;
  checksum: string;
  routes: number;
  learning?: boolean;
  rollback_of: string | null;
  tested_at: string | null;
  approved_by: string | null;
  approved_at: string | null;
  activated_at: string | null;
}

export interface PolicyTest {
  name: string;
  request: Probe;
  expect_action: string;
  expect_reason: string;
  created_by: string;
  created_at: string;
}

export interface PolicyTestSummary {
  total: number;
  passed: number;
  failed: { name: string; expected: string; got_action: string; got_reason: string }[] | null;
}

export interface TestedVersion extends PolicyVersion {
  test_summary: PolicyTestSummary;
}

export interface RolloutPointer {
  id: string;
  label: string;
  serial: number;
}

export interface RolloutAgent {
  id: string;
  name: string;
  connected: boolean;
  policy_version: string;
  policy_serial: number;
  policy_error: string;
  assigned_label: string;
  assigned_serial: number;
  in_canary: boolean;
}

export interface RolloutStatus {
  active: RolloutPointer | null;
  canary: RolloutPointer | null;
  shadow: RolloutPointer | null;
  agents: RolloutAgent[] | null;
}

export interface Finding {
  text: string;
  start: number;
  end: number;
  kind: string;
  target?: string;
  detail: string;
}

export type ParamPlace = "path" | "query" | "header" | "body";

export interface HandParam {
  in: ParamPlace;
  param: PolicyParam;
}

export interface ParamRef {
  in: ParamPlace;
  name: string;
}

export interface GroupParam {
  in: ParamPlace;
  source: "text" | "hand";
  param: PolicyParam;
}

export interface GroupRoute {
  method: string;
  id: string;
  route: PolicyRoute | null;
  detail?: string;
  replaces: boolean;
}

export interface AssistRequest {
  text: string;
  id: string;
  path: string;
  method?: string;
  methods?: string[];
  params?: HandParam[];
  remove?: ParamRef[];
}

export interface AssistNote {
  kind: string;
  target?: string;
  detail: string;
}

export interface AssistExample {
  name: string;
  location: string;
  accepted: string[];
  rejected: string[];
}

export interface ModelAssist {
  used: boolean;
  provider: string;
  model?: string;
  reason?: string;
  cost: string;
  route: PolicyRoute | null;
  route_detail?: string;
  notes: AssistNote[];
  examples: AssistExample[];
}

export interface AssistResult {
  draft: {
    understood: Finding[] | null;
    unsupported: Finding[] | null;
    query?: PolicyParam[] | null;
    path_params?: PolicyParam[] | null;
    body?: PolicyParam[] | null;
    response?: string[] | null;
  };
  route: PolicyRoute | null;
  route_detail?: string;
  assist?: ModelAssist | null;
  routes?: GroupRoute[];
  params?: GroupParam[];
}

export type AiProvider = "local" | "celeris";

export interface AiSampling {
  enabled: boolean;
  random_per_million: number;
  uncertain_per_million: number;
  per_minute: number;
  queue: number;
}

export interface AiLimits {
  timeout_seconds: number;
  calls_per_minute: number;
  intake_per_minute: number;
  queue: number;
}

export interface AiSettings {
  provider: string;
  external_calls: boolean;
  privacy_confirmed: boolean;
  privacy_confirmed_by: string | null;
  privacy_confirmed_at: string | null;
  privacy_basis: string;
  draft_assist: boolean;
  traffic_review: boolean;
  monthly_cap: string;
  sampling: AiSampling;
  limits: AiLimits;
  key_installed: boolean;
  required_acknowledgement: string;
  revision: number;
  updated_by: string | null;
  updated_at: string | null;
}

export interface AiSettingsUpdate {
  provider: string;
  external_calls: boolean;
  acknowledgement?: string;
  privacy_confirmed: boolean;
  draft_assist: boolean;
  traffic_review: boolean;
  monthly_cap: string;
  sampling: AiSampling;
  limits: AiLimits;
}

export interface AiStatus {
  provider: string;
  key_installed: boolean;
  connection: string;
  month: string;
  spent: string;
  unreconciled: string;
  reserved: string;
  cap: string;
  queue_depth: number;
  reviews: Record<string, number> | null;
  last_error_class: string | null;
  last_error_at: string | null;
  paused_until: string | null;
}

export interface AiSample {
  id: string;
  site_id: string;
  route_id: string;
  policy_version: string;
  trigger: string;
  at: string;
  received_at: string;
  field: { name: string; location: string; type: string; length: number };
  excerpt: string;
  redactions: number;
  truncated: boolean;
  state: string;
  scores: Record<string, number> | null;
  provider: string;
  model: string;
  error_class: string;
  finished_at: string | null;
}

export interface AiPage<T> {
  items: T[] | null;
  next: string | null;
  note: string;
}

export interface AiEvaluation {
  question: string;
  reviews: number;
  agreeing: number;
  share_percent: number;
  mean_score: number;
  min_score: number;
  max_score: number;
  score_bound: number;
  min_reviews: number;
  min_share_percent: number;
  window_start: string;
  window_end: string;
}

export interface AiProposal {
  operation: string;
  site_id: string;
  route_id: string;
  location: string;
  field: string;
  max_length: number;
  observed_reason: string;
}

export interface AiRecommendation {
  id: string;
  kind: string;
  site_id: string;
  route_id: string;
  method: string;
  route: string;
  location: string;
  field: string;
  model: { provider: string; name: string; version: string };
  evaluation: AiEvaluation;
  examples: { sample_id: string; excerpt: string; score: number; truncated: boolean }[] | null;
  proposed_change: { available: boolean; change: AiProposal | null; reason: string };
  state: string;
  feedback: { verdict: string; note: string; by: string; at: string } | null;
  created_at: string;
  updated_at: string;
  decided_by: string | null;
  decided_at: string | null;
  decision_note: string;
  draft_revision: number | null;
  score_note: string;
}

export interface AiTestResult {
  provider: string;
  model: string;
  outcome: string;
  connection: string;
  scores: Record<string, number> | null;
  latency_ms: number;
  note: string;
}

export interface Probe {
  name?: string;
  method: string;
  path: string;
  query: { name: string; value: string }[];
  headers?: Record<string, string>;
  body?: Record<string, unknown>;
  content_type?: string;
}

export interface BulkModeResult {
  changed: number;
  draft: PolicyDraft;
}

export interface TrySample {
  id: string;
  route_id: string;
  at: string;
  redactions: number;
  truncated: boolean;
  field: { name: string; location: string };
  request: Probe;
}

export interface Verdict {
  action: string;
  would_action: string;
  route_id: string;
  origin: string;
  severity: string;
  reason_code: string;
  rule_id: string;
  field: string;
  client_status: number;
}

export interface Simulated {
  name: string;
  draft: Verdict | null;
  active: Verdict | null;
  changed: boolean;
}

export interface ImpactTally {
  evaluated: number;
  reliable: number;
  masked: number;
}

export interface ImpactRouteRow extends ImpactTally {
  route_id: string;
  allowed_to_refused: number;
  refused_to_allowed: number;
  observed_only: number;
}

export interface ImpactReport {
  state: string;
  candidate: { kind: string; id?: string; label?: string; revision?: number };
  baseline: { id: string; label: string } | null;
  window: { from: string; to: string; hours: number };
  samples: ImpactTally & {
    events: ImpactTally;
    field_samples: ImpactTally;
    masked_reasons: Record<string, number>;
  };
  decisions: {
    changed: number;
    allowed_to_refused: number;
    refused_to_allowed: number;
    observed_only: number;
    routes: ImpactRouteRow[];
    routes_omitted: number;
  };
  sessions: {
    affected: number;
    newly_refused: number;
    newly_allowed: number;
    unverified: number;
  };
  tasks: {
    estimate: boolean;
    eligible_refusals: number;
    addresses: number;
    sessions: number;
    temporary_tasks: number;
    thresholds: { severity: string; count: number; window_seconds: number; duration_seconds: number };
  };
  limits: { max_events: number; max_samples: number; max_versions: number; time_limit_ms: number };
  partial: {
    events_capped: boolean;
    samples_capped: boolean;
    time_limit_reached: boolean;
    skipped: number;
  };
  generated_at: string;
}

export interface DesignerResource {
  kind: string;
  id: string;
  name: string;
  detail?: string;
  selectable: boolean;
  settings: Record<string, string>;
}

export interface Discovery {
  resources: DesignerResource[];
  issues: Limit[];
  truncated: boolean;
}

export interface DesignerVariable {
  name: string;
  type: string;
  example: string;
  header: boolean;
  required: boolean;
  operations: string[];
}

export interface DesignerAuthField {
  name: string;
  kind: string;
  optional?: boolean;
  choices: string[];
}

export interface DesignerAuthKind {
  type: string;
  fields: DesignerAuthField[];
}

export interface DesignerBounds {
  timeout_ms: number;
  max_attempts: number;
  max_ttl_seconds: number;
  accept_codes: number;
  states: number;
  body_fields: number;
  body_depth: number;
  template_bytes: number;
}

export interface DesignerRules {
  format: string;
  variables: DesignerVariable[];
  headers: string[];
  auth: DesignerAuthKind[];
  methods: Record<string, string[]>;
  fields: Record<string, string[]>;
  bounds: DesignerBounds;
}

export interface DesignerSample {
  ip?: string;
  reason_code?: string;
  ttl_seconds?: number;
  remote_id?: string;
}

export interface DesignerMock {
  status: number;
  body?: unknown;
}

export interface Simulation {
  operation: string;
  requests: Step[];
  verdict: string;
  code: string;
  kind?: string;
  remote_id?: string;
  state?: string;
  evidence: string;
  follow_up?: string;
  network_requests: number;
}

export type MailSecurity = "starttls" | "tls" | "none";

export interface MailDelivery {
  state: "sent" | "failed";
  at: string;
  code: string;
}

export interface MailSettings {
  configured: boolean;
  host: string;
  port: number;
  security: MailSecurity | "";
  username: string;
  password_set: boolean;
  from_address: string;
  from_name: string;
  revision: number;
  updated_at: string | null;
  updated_by: string | null;
  last: MailDelivery | null;
  queued: number;
}

export interface MailSettingsUpdate {
  host: string;
  port: number;
  security: MailSecurity;
  username: string;
  password?: string;
  from_address: string;
  from_name: string;
  revision: number;
}

export interface MailTestResult {
  state: "sent";
}
