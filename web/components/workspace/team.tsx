"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { useApp } from "@/components/app";
import {
  Checkbox,
  DataTable,
  EmptyState,
  ForbiddenState,
  StateBadge,
  TabPanel,
  Tabs,
} from "@/components/kit";
import type { Column } from "@/components/kit";
import { useReauth } from "@/components/reauth";
import { useSession } from "@/components/session";
import { useToast } from "@/components/toast";
import {
  Button,
  Dialog,
  ErrorNotice,
  FieldAction,
  FieldRow,
  Notice,
  SelectField,
  TextAreaField,
  TextField,
} from "@/components/ui";
import { ResourceView, useResource, useUrlFilters } from "@/components/workspace/context";
import { Screen } from "@/components/workspace/shell";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import type { Invitation, Member, TeamCustomRole, TeamEnvironment } from "@/lib/api/types";
import type { FilterSchema } from "@/lib/filters";
import { hasKey } from "@/lib/i18n";
import { AREAS, OWNER_ONLY, can, isPermission } from "@/lib/permissions";
import {
  ROLE_DESCRIPTION_LIMIT,
  ROLE_NAME_LIMIT,
  grantable,
  inviteBody,
  manageable,
  memberChange,
  roleChoices,
  roleLabel,
  roleProblems,
  rolePayload,
  roleValue,
} from "@/lib/views/team";
import type { RoleChoice, RoleDraft } from "@/lib/views/team";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const TABS = ["members", "roles"] as const;
type TabId = (typeof TABS)[number];
const TEAM_FILTERS = { tab: { kind: "enum", values: TABS } } as const satisfies FilterSchema;

function TeamError(props: { error: unknown; testId: string }) {
  const { t } = useApp();
  if (isApiError(props.error)) {
    const key = `team.error.${props.error.code}`;
    if (hasKey(key)) {
      return (
        <div role="alert" data-testid={props.testId} data-code={props.error.code}>
          <Notice tone="bad" title={t(key)} />
        </div>
      );
    }
  }
  return <ErrorNotice error={props.error} testId={props.testId} />;
}

function useCatalogue(enabled: boolean) {
  const { org } = useSession();
  return useResource(enabled && org !== null ? `team-roles:${org.organization_id}` : null, (signal) =>
    api.team.roles(signal),
  );
}

function useEnvironments(enabled: boolean) {
  const { org } = useSession();
  return useResource(enabled && org !== null ? `team-environments:${org.organization_id}` : null, () =>
    api.team.environments(),
  );
}

function RoleOptions(props: { choices: RoleChoice[]; current?: string }) {
  const { t, label } = useApp();
  const builtIn = props.choices.filter((item) => item.builtIn);
  const custom = props.choices.filter((item) => !item.builtIn);
  const option = (item: RoleChoice) => (
    <option key={item.value} value={item.value} disabled={!item.allowed && item.value !== props.current}>
      {item.allowed || item.value === props.current
        ? item.builtIn
          ? label("role", item.name)
          : item.name
        : t("team.roleUnavailable", { name: item.builtIn ? label("role", item.name) : item.name })}
    </option>
  );
  return (
    <>
      <optgroup label={t("team.builtInRoles")}>{builtIn.map(option)}</optgroup>
      {custom.length > 0 ? <optgroup label={t("team.customRoles")}>{custom.map(option)}</optgroup> : null}
    </>
  );
}

function ScopeOptions(props: { environments: readonly TeamEnvironment[] }) {
  const { t } = useApp();
  return (
    <>
      <option value="">{t("team.scopeAll")}</option>
      {props.environments.map((item) => (
        <option key={item.id} value={item.id}>
          {t("team.scopeName", { project: item.project_name, name: item.name })}
        </option>
      ))}
    </>
  );
}

function InviteForm(props: {
  choices: RoleChoice[];
  environments: readonly TeamEnvironment[];
  onInvited: () => void;
}) {
  const { t } = useApp();
  const { guard, dialog } = useReauth();
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("read_only");
  const [scope, setScope] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const owner = role === "owner";
  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await guard(() => api.team.invite(inviteBody(email, role, owner ? "" : scope)));
      toast("ok", t("team.invited", { email: email.trim() }));
      setEmail("");
      props.onInvited();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {dialog}
      <form
        onSubmit={submit}
        noValidate
        className="flex flex-col gap-3 rounded-lg border border-line bg-surface p-4"
        data-testid="invite-form"
      >
        <h2 className="text-sm font-semibold text-fg">{t("team.invite")}</h2>
        <TeamError error={error} testId="invite-error" />
        <FieldRow className="md:grid-cols-2 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
          <TextField
            label={t("signin.email")}
            type="email"
            autoComplete="off"
            value={email}
            maxLength={254}
            required
            onChange={(event) => setEmail(event.target.value)}
            testId="invite-email"
          />
          <SelectField
            label={t("team.role")}
            value={role}
            onChange={(event) => setRole(event.target.value)}
            testId="invite-role"
          >
            <RoleOptions choices={props.choices} />
          </SelectField>
          <SelectField
            label={t("team.scope")}
            value={owner ? "" : scope}
            disabled={owner}
            onChange={(event) => setScope(event.target.value)}
            testId="invite-scope"
          >
            <ScopeOptions environments={props.environments} />
          </SelectField>
          <FieldAction>
            <Button
              type="submit"
              variant="primary"
              busy={busy}
              disabled={!EMAIL.test(email.trim())}
              data-testid="invite-submit"
            >
              {t("team.inviteSubmit")}
            </Button>
          </FieldAction>
        </FieldRow>
        <p className="text-xs text-muted">{t("team.inviteHint")}</p>
      </form>
    </>
  );
}

function AccessDialog(props: {
  member: Member | null;
  choices: RoleChoice[];
  environments: readonly TeamEnvironment[];
  onClose: () => void;
  onSaved: (member: Member) => void;
}) {
  const { t, label } = useApp();
  const { guard, dialog } = useReauth();
  const [role, setRole] = useState("");
  const [scope, setScope] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const [shown, setShown] = useState<string | null>(null);
  const member = props.member;
  if (member !== null && shown !== member.user_id) {
    setShown(member.user_id);
    setRole(roleValue(member.role, member.custom_role_id));
    setScope(member.environment_id ?? "");
    setError(undefined);
  }
  if (member === null && shown !== null) {
    setShown(null);
  }
  const owner = role === "owner";
  const change = member === null ? null : memberChange(member, role, owner ? "" : scope);
  const name = member === null ? "" : member.name || member.email;
  const target = props.choices.find((item) => item.value === role);
  const environment = props.environments.find((item) => item.id === scope);
  async function save() {
    if (member === null || change === null) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const saved = await guard(() => api.team.updateMember(member.user_id, change));
      props.onSaved(saved);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {dialog}
      <Dialog
        open={member !== null}
        title={t("team.editTitle", { name })}
        onClose={props.onClose}
        testId="member-access-dialog"
      >
        {member ? (
          <div className="flex flex-col gap-4">
            <p className="text-sm text-muted">{t("team.editLead")}</p>
            <TeamError error={error} testId="access-error" />
            <SelectField
              label={t("team.role")}
              value={role}
              onChange={(event) => setRole(event.target.value)}
              testId="access-role"
            >
              <RoleOptions choices={props.choices} current={roleValue(member.role, member.custom_role_id)} />
            </SelectField>
            <SelectField
              label={t("team.scope")}
              value={owner ? "" : scope}
              disabled={owner}
              onChange={(event) => setScope(event.target.value)}
              testId="access-scope"
            >
              <ScopeOptions environments={props.environments} />
            </SelectField>
            <dl
              className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-sm"
              data-testid="access-summary"
            >
              <dt className="text-muted">{t("team.from")}</dt>
              <dd className="break-words">
                {roleLabel(label, member)} · {member.environment_name ?? t("team.scopeAll")}
              </dd>
              <dt className="text-muted">{t("team.to")}</dt>
              <dd className="break-words">
                {target ? (target.builtIn ? label("role", target.name) : target.name) : role} ·{" "}
                {owner || environment === undefined ? t("team.scopeAll") : environment.name}
              </dd>
            </dl>
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={props.onClose}>{t("common.cancel")}</Button>
              <Button
                variant="primary"
                busy={busy}
                disabled={change === null}
                onClick={() => void save()}
                data-testid="access-save"
              >
                {t("team.editSave")}
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </>
  );
}

export function MembersPanel() {
  const { t, time, label } = useApp();
  const { org, view } = useSession();
  const { guard, dialog } = useReauth();
  const toast = useToast();
  const mayUpdate = can(org, "member.update");
  const mayInvite = can(org, "member.invite");
  const mayRemove = can(org, "member.remove");
  const mayRead = can(org, "member.read");
  const members = useResource(org === null || !mayRead ? null : `members:${org.organization_id}`, () =>
    api.org.members(),
  );
  const invitations = useResource(
    org === null || !mayInvite ? null : `invitations:${org.organization_id}`,
    () => api.org.invitations(),
  );
  const catalogue = useCatalogue(mayInvite || mayUpdate);
  const environments = useEnvironments(mayInvite || mayUpdate);
  const custom: TeamCustomRole[] = catalogue.data?.custom ?? [];
  const choices = roleChoices(org, custom);
  const places = environments.data ?? [];
  const [error, setError] = useState<unknown>(undefined);
  const [removing, setRemoving] = useState<Member | null>(null);
  const [editing, setEditing] = useState<Member | null>(null);
  const [busy, setBusy] = useState("");

  async function act(id: string, action: () => Promise<unknown>, message: string) {
    setBusy(id);
    setError(undefined);
    try {
      await guard(action);
      toast("ok", message);
      members.reload();
      invitations.reload();
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy("");
    }
  }

  const memberColumns: Column<Member>[] = [
    {
      id: "name",
      header: t("team.member"),
      cell: (row) => (
        <span className="flex flex-col">
          <span className="font-medium">{row.name || row.email}</span>
          <span className="text-xs text-muted">{row.email}</span>
        </span>
      ),
    },
    {
      id: "role",
      header: t("team.role"),
      cell: (row) => <span data-testid="member-role">{roleLabel(label, row)}</span>,
    },
    {
      id: "scope",
      header: t("team.scope"),
      cell: (row) => <span data-testid="member-scope">{row.environment_name ?? t("team.scopeAll")}</span>,
    },
    {
      id: "mfa",
      header: t("team.mfa"),
      cell: (row) => (
        <StateBadge state={row.mfa_enabled ? "allow" : "review"}>
          {row.mfa_enabled ? t("team.mfaOn") : t("team.mfaOff")}
        </StateBadge>
      ),
    },
    {
      id: "seen",
      header: t("team.lastSignIn"),
      cell: (row) => <span className="tabular">{time(row.last_sign_in_at)}</span>,
    },
    {
      id: "joined",
      header: t("team.joined"),
      cell: (row) => <span className="tabular">{time(row.joined_at)}</span>,
    },
    ...(mayUpdate || mayRemove
      ? [
          {
            id: "actions",
            header: t("integrations.actions"),
            cell: (row: Member) => {
              const allowed = manageable(org, view.user.id, row, custom);
              const name = row.name || row.email;
              return (
                <span className="flex flex-wrap gap-1">
                  {mayUpdate ? (
                    <Button
                      variant="ghost"
                      disabled={!allowed || busy === row.user_id}
                      aria-label={t("team.editOf", { name })}
                      onClick={() => setEditing(row)}
                      data-testid="member-edit"
                    >
                      {t("team.edit")}
                    </Button>
                  ) : null}
                  {mayRemove ? (
                    <Button
                      variant="ghost"
                      disabled={
                        row.user_id === view.user.id || (row.role === "owner" && org?.role !== "owner")
                      }
                      aria-label={t("team.removeOf", { name })}
                      onClick={() => setRemoving(row)}
                      data-testid="member-remove"
                    >
                      {t("common.remove")}
                    </Button>
                  ) : null}
                </span>
              );
            },
          } satisfies Column<Member>,
        ]
      : []),
  ];

  const invitationColumns: Column<Invitation>[] = [
    { id: "email", header: t("signin.email"), cell: (row) => row.email },
    { id: "role", header: t("team.role"), cell: (row) => roleLabel(label, row) },
    { id: "scope", header: t("team.scope"), cell: (row) => row.environment_name ?? t("team.scopeAll") },
    {
      id: "expires",
      header: t("restriction.expires"),
      cell: (row) => <span className="tabular">{time(row.expires_at)}</span>,
    },
    {
      id: "revoke",
      header: t("integrations.actions"),
      cell: (row) => (
        <Button
          variant="ghost"
          busy={busy === row.id}
          aria-label={t("team.revokeOf", { email: row.email })}
          onClick={() =>
            void act(row.id, () => api.org.revokeInvitation(row.id), t("team.invitationRevoked"))
          }
          data-testid="invitation-revoke"
        >
          {t("team.revokeInvitation")}
        </Button>
      ),
    },
  ];

  if (!mayRead) {
    return <ForbiddenState />;
  }
  return (
    <>
      {dialog}
      <TeamError error={error} testId="team-error" />
      <ResourceView
        state={members}
        rows={4}
        isEmpty={(data) => data.length === 0}
        empty={<EmptyState title={t("team.empty")} testId="members-empty" />}
      >
        {(data) => (
          <DataTable
            label={t("team.members")}
            columns={memberColumns}
            rows={data}
            rowKey={(row) => row.user_id}
            testId="members-table"
          />
        )}
      </ResourceView>
      {mayInvite ? (
        <>
          <InviteForm choices={choices} environments={places} onInvited={invitations.reload} />
          <h2 className="text-sm font-semibold text-fg">{t("team.invitations")}</h2>
          <ResourceView
            state={invitations}
            rows={2}
            isEmpty={(data) => data.length === 0}
            empty={<EmptyState title={t("team.invitationsEmpty")} testId="invitations-empty" />}
          >
            {(data) => (
              <DataTable
                label={t("team.invitations")}
                columns={invitationColumns}
                rows={data}
                rowKey={(row) => row.id}
                testId="invitations-table"
              />
            )}
          </ResourceView>
        </>
      ) : (
        <p className="text-sm text-muted" data-testid="invite-forbidden">
          {t("team.inviteForbidden")}
        </p>
      )}
      <AccessDialog
        member={editing}
        choices={choices}
        environments={places}
        onClose={() => setEditing(null)}
        onSaved={(saved) => {
          setEditing(null);
          toast("ok", t("team.accessChanged", { name: saved.name || saved.email }));
          members.reload();
        }}
      />
      <Dialog
        open={removing !== null}
        title={t("team.removeTitle")}
        onClose={() => setRemoving(null)}
        testId="member-remove-dialog"
      >
        {removing ? (
          <div className="flex flex-col gap-4">
            <p className="text-sm text-muted">
              {t("team.removeLead", { name: removing.name || removing.email })}
            </p>
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setRemoving(null)}>{t("common.cancel")}</Button>
              <Button
                variant="danger"
                onClick={() => {
                  const target = removing;
                  setRemoving(null);
                  void act(target.user_id, () => api.org.removeMember(target.user_id), t("team.removed"));
                }}
                data-testid="member-remove-confirm"
              >
                {t("common.remove")}
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </>
  );
}

const EMPTY_DRAFT: RoleDraft = { name: "", description: "", permissions: [] };

function RoleEditor(props: {
  open: boolean;
  role: TeamCustomRole | null;
  onClose: () => void;
  onSaved: (role: TeamCustomRole, created: boolean) => void;
}) {
  const { t, label } = useApp();
  const { org } = useSession();
  const [draft, setDraft] = useState<RoleDraft>(EMPTY_DRAFT);
  const [shown, setShown] = useState<string | null>(null);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);
  const identity = props.open ? (props.role?.id ?? "new") : null;
  if (identity !== shown) {
    setShown(identity);
    setDraft(
      props.role
        ? { name: props.role.name, description: props.role.description, permissions: props.role.permissions }
        : EMPTY_DRAFT,
    );
    setTouched(false);
    setError(undefined);
  }
  const problems = roleProblems(draft);
  const payload = rolePayload(draft, props.role ?? undefined);
  function toggle(permission: string, on: boolean) {
    setDraft((current) => ({
      ...current,
      permissions: on
        ? [...current.permissions, permission]
        : current.permissions.filter((item) => item !== permission),
    }));
  }
  async function submit(event: FormEvent) {
    event.preventDefault();
    setTouched(true);
    if (problems.length > 0 || payload === null) {
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const saved = props.role
        ? await api.team.updateRole(props.role.id, payload)
        : await api.team.createRole(payload);
      props.onSaved(saved, props.role === null);
    } catch (failure) {
      setError(failure);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog
      open={props.open}
      title={props.role ? t("roles.editTitle", { name: props.role.name }) : t("roles.newTitle")}
      onClose={props.onClose}
      testId="role-editor"
    >
      {props.open ? (
        <form onSubmit={submit} noValidate className="flex flex-col gap-4">
          <TeamError error={error} testId="role-error" />
          <TextField
            label={t("roles.name")}
            value={draft.name}
            maxLength={ROLE_NAME_LIMIT}
            required
            error={touched && problems.includes("name") ? t("roles.problemName") : undefined}
            onChange={(event) => setDraft({ ...draft, name: event.target.value })}
            testId="role-name"
          />
          <TextAreaField
            label={t("roles.description")}
            value={draft.description}
            maxLength={ROLE_DESCRIPTION_LIMIT}
            optional
            error={touched && problems.includes("description") ? t("roles.problemDescription") : undefined}
            onChange={(event) => setDraft({ ...draft, description: event.target.value })}
            testId="role-description"
          />
          <fieldset className="flex max-h-[45vh] flex-col gap-3 overflow-y-auto rounded-md border border-line p-3">
            <legend className="px-1 text-sm font-medium text-fg">{t("roles.permissions")}</legend>
            {touched && problems.includes("permissions") ? (
              <p className="text-xs font-medium text-bad-fg" role="alert">
                {t("roles.problemPermissions")}
              </p>
            ) : null}
            {AREAS.map((area) => (
              <div key={area.area} className="flex flex-col">
                <p className="text-xs font-semibold text-muted">{label("roles.area", area.area)}</p>
                {area.permissions.map((permission) => {
                  const allowed = grantable(org, permission);
                  return (
                    <Checkbox
                      key={permission}
                      checked={draft.permissions.includes(permission)}
                      disabled={!allowed}
                      onChange={(on) => toggle(permission, on)}
                      label={
                        <span className="flex flex-col">
                          <span>{label("roles.permission", permission)}</span>
                          {!allowed ? (
                            <span className="text-xs text-muted">
                              {OWNER_ONLY.includes(permission) ? t("roles.ownerOnly") : t("roles.notHeld")}
                            </span>
                          ) : null}
                        </span>
                      }
                      testId={`role-permission-${permission}`}
                    />
                  );
                })}
              </div>
            ))}
          </fieldset>
          <div className="flex flex-wrap justify-end gap-2">
            <Button onClick={props.onClose}>{t("common.cancel")}</Button>
            <Button
              type="submit"
              variant="primary"
              busy={busy}
              disabled={payload === null && props.role !== null}
              data-testid="role-save"
            >
              {t("roles.save")}
            </Button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}

export function RolesPanel() {
  const { t, label, number } = useApp();
  const { org } = useSession();
  const toast = useToast();
  const manage = can(org, "member.roles");
  const mayRead = can(org, "member.read");
  const catalogue = useCatalogue(mayRead);
  const [editing, setEditing] = useState<TeamCustomRole | null>(null);
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState<TeamCustomRole | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(undefined);

  async function remove(role: TeamCustomRole) {
    setBusy(true);
    setError(undefined);
    try {
      await api.team.deleteRole(role.id);
      setDeleting(null);
      toast("ok", t("roles.deleted", { name: role.name }));
      catalogue.reload();
    } catch (failure) {
      setDeleting(null);
      setError(failure);
    } finally {
      setBusy(false);
    }
  }

  const customColumns: Column<TeamCustomRole>[] = [
    {
      id: "name",
      header: t("roles.name"),
      cell: (row) => (
        <span className="flex max-w-80 flex-col whitespace-normal">
          <span className="font-medium">{row.name}</span>
          {row.description ? <span className="text-xs text-muted">{row.description}</span> : null}
        </span>
      ),
    },
    {
      id: "permissions",
      header: t("roles.permissions"),
      cell: (row) => (
        <span className="flex max-w-96 flex-wrap gap-1 whitespace-normal" data-testid="role-permissions">
          {row.permissions.filter(isPermission).map((permission) => (
            <code key={permission} className="rounded bg-raised px-1.5 py-0.5 font-mono text-xs">
              {permission}
            </code>
          ))}
        </span>
      ),
    },
    {
      id: "usage",
      header: t("roles.usage"),
      cell: (row) => (
        <span className="tabular">
          {t("roles.usageCount", { members: number(row.members), invitations: number(row.invitations) })}
        </span>
      ),
    },
    ...(manage
      ? [
          {
            id: "actions",
            header: t("integrations.actions"),
            cell: (row: TeamCustomRole) => (
              <span className="flex flex-wrap gap-1">
                <Button
                  variant="ghost"
                  aria-label={t("roles.editOf", { name: row.name })}
                  onClick={() => setEditing(row)}
                  data-testid="role-edit"
                >
                  {t("roles.edit")}
                </Button>
                <Button
                  variant="ghost"
                  aria-label={t("roles.deleteOf", { name: row.name })}
                  onClick={() => setDeleting(row)}
                  data-testid="role-delete"
                >
                  {t("roles.delete")}
                </Button>
              </span>
            ),
          } satisfies Column<TeamCustomRole>,
        ]
      : []),
  ];

  const builtInColumns: Column<{ id: string; permissions: string[] }>[] = [
    { id: "name", header: t("roles.name"), cell: (row) => label("role", row.id) },
    {
      id: "count",
      header: t("roles.permissions"),
      cell: (row) => (
        <span className="tabular">{t("roles.permissionCount", { n: number(row.permissions.length) })}</span>
      ),
    },
  ];

  if (!mayRead) {
    return <ForbiddenState />;
  }
  return (
    <>
      <TeamError error={error} testId="roles-error" />
      {manage ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-sm text-muted">{t("roles.lead")}</p>
          <Button variant="primary" onClick={() => setCreating(true)} data-testid="role-create">
            {t("roles.create")}
          </Button>
        </div>
      ) : (
        <Notice tone="info" testId="roles-readonly">
          {t("roles.readOnly")}
        </Notice>
      )}
      <ResourceView state={catalogue} rows={3}>
        {(data) => (
          <>
            <h2 className="text-sm font-semibold text-fg">{t("roles.custom")}</h2>
            {data.custom.length === 0 ? (
              <EmptyState
                title={t("roles.customEmpty")}
                lead={t("roles.customEmptyLead")}
                testId="roles-empty"
              />
            ) : (
              <DataTable
                label={t("roles.custom")}
                columns={customColumns}
                rows={data.custom}
                rowKey={(row) => row.id}
                testId="roles-table"
              />
            )}
            <h2 className="text-sm font-semibold text-fg">{t("roles.builtIn")}</h2>
            <p className="text-sm text-muted">{t("roles.builtInLead")}</p>
            <DataTable
              label={t("roles.builtIn")}
              columns={builtInColumns}
              rows={data.built_in}
              rowKey={(row) => row.id}
              testId="builtin-roles-table"
            />
            <h2 className="text-sm font-semibold text-fg">{t("roles.catalogue")}</h2>
            <div className="grid gap-4 lg:grid-cols-2" data-testid="permission-catalogue">
              {data.areas.map((area) => (
                <section
                  key={area.area}
                  aria-labelledby={`area-${area.area}`}
                  className="flex flex-col gap-2 rounded-lg border border-line bg-surface p-4"
                >
                  <h3 id={`area-${area.area}`} className="text-sm font-semibold text-fg">
                    {label("roles.area", area.area)}
                  </h3>
                  <ul className="flex flex-col gap-2">
                    {area.permissions.map((permission) => (
                      <li
                        key={permission}
                        className="flex flex-col text-sm"
                        data-testid={`permission-${permission}`}
                      >
                        <code className="font-mono text-xs break-all text-muted">{permission}</code>
                        <span>{label("roles.permission", permission)}</span>
                      </li>
                    ))}
                  </ul>
                </section>
              ))}
            </div>
          </>
        )}
      </ResourceView>
      <RoleEditor
        open={creating || editing !== null}
        role={editing}
        onClose={() => {
          setCreating(false);
          setEditing(null);
        }}
        onSaved={(role, created) => {
          setCreating(false);
          setEditing(null);
          toast("ok", t(created ? "roles.created" : "roles.updated", { name: role.name }));
          catalogue.reload();
        }}
      />
      <Dialog
        open={deleting !== null}
        title={t("roles.deleteTitle", { name: deleting?.name ?? "" })}
        onClose={() => setDeleting(null)}
        testId="role-delete-dialog"
      >
        {deleting ? (
          <div className="flex flex-col gap-4">
            <p className="text-sm text-muted">{t("roles.deleteLead")}</p>
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setDeleting(null)}>{t("common.cancel")}</Button>
              <Button
                variant="danger"
                busy={busy}
                onClick={() => void remove(deleting)}
                data-testid="role-delete-confirm"
              >
                {t("roles.delete")}
              </Button>
            </div>
          </div>
        ) : null}
      </Dialog>
    </>
  );
}

export function Team() {
  const { t } = useApp();
  const [filters, setFilters] = useUrlFilters(TEAM_FILTERS);
  const tab: TabId = TABS.find((item) => item === filters.tab) ?? "members";
  return (
    <Screen crumb="nav.team" title={t("team.title")} lead={t("team.lead")}>
      <Tabs
        label={t("team.title")}
        base="team"
        tabs={TABS.map((id) => ({ id, label: t(`team.tab.${id}`) }))}
        value={tab}
        onChange={(next) => setFilters({ tab: next === "members" ? "" : next })}
      />
      <TabPanel base="team" id={tab}>
        {tab === "members" ? <MembersPanel /> : <RolesPanel />}
      </TabPanel>
    </Screen>
  );
}
