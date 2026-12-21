import { ApiError } from "../api/client.ts";
import type { PlatformHealth } from "../api/platform.ts";

export interface HealthFigure {
  id: string;
  value: number | string;
  marked: boolean;
}

export interface HealthSection {
  id: keyof PlatformHealth;
  computed_at: string;
  figures: HealthFigure[];
}

function figure(id: string, value: number | string, marked = false): HealthFigure {
  return { id, value, marked };
}

export function healthSections(view: PlatformHealth): HealthSection[] {
  const { organizations, agents, migrations, alert_deliveries: deliveries, usage, review, build } = view;
  return [
    {
      id: "organizations",
      computed_at: organizations.computed_at,
      figures: [
        figure("active", organizations.active),
        figure("suspended", organizations.suspended),
        figure("deleted", organizations.deleted),
      ],
    },
    {
      id: "agents",
      computed_at: agents.computed_at,
      figures: [
        figure("active", agents.active),
        figure("seen_recently", agents.seen_recently, agents.seen_recently < agents.active),
        figure("certificates_expiring", agents.certificates_expiring, agents.certificates_expiring > 0),
      ],
    },
    {
      id: "migrations",
      computed_at: migrations.computed_at,
      figures: [figure("applied", migrations.applied), figure("latest", migrations.latest)],
    },
    {
      id: "alert_deliveries",
      computed_at: deliveries.computed_at,
      figures: [
        figure("queued", deliveries.queued),
        figure("sending", deliveries.sending),
        figure("failed_last_hour", deliveries.failed_last_hour, deliveries.failed_last_hour > 0),
      ],
    },
    {
      id: "usage",
      computed_at: usage.computed_at,
      figures: [
        figure("open_gaps", usage.open_gaps, usage.open_gaps > 0),
        figure("minute_rows_last_hour", usage.minute_rows_last_hour),
      ],
    },
    {
      id: "review",
      computed_at: review.computed_at,
      figures: [
        figure("halted_organizations", review.halted_organizations, review.halted),
        figure("queued", review.queued),
        figure("reviewing", review.reviewing),
      ],
    },
    { id: "build", computed_at: build.computed_at, figures: [figure("version", build.version)] },
  ];
}

export type StaffState = "none" | "mfa" | "ready";

export function staffState(
  session: { staff_role: string | null; user: { mfa_enabled: boolean } } | undefined,
): StaffState {
  if (session === undefined || session.staff_role === null || session.staff_role === "") {
    return "none";
  }
  return session.user.mfa_enabled ? "ready" : "mfa";
}

export function searchOrganizations<T extends { id: string; slug: string; name: string }>(
  items: readonly T[],
  text: string,
): T[] {
  const wanted = text.trim().toLowerCase();
  if (wanted === "") {
    return [...items];
  }
  return items.filter((item) =>
    [item.id, item.slug, item.name].some((field) => field.toLowerCase().includes(wanted)),
  );
}

export type StaffProblem = "" | "none" | "mfa" | "reauth" | "grant" | "other";

const PROBLEMS: Record<string, StaffProblem> = {
  NOT_FOUND: "none",
  MFA_REQUIRED_FOR_STAFF: "mfa",
  REAUTH_REQUIRED: "reauth",
  SUPPORT_GRANT_REQUIRED: "grant",
};

export function staffProblem(error: unknown): StaffProblem {
  if (error === undefined || error === null) {
    return "";
  }
  return error instanceof ApiError ? (PROBLEMS[error.code] ?? "other") : "other";
}

export function grantState<T extends { grant_id: string }>(
  data: T | undefined,
  error: unknown,
): "loading" | "granted" | "missing" | "error" {
  if (data !== undefined) {
    return "granted";
  }
  if (error === undefined || error === null) {
    return "loading";
  }
  return staffProblem(error) === "grant" ? "missing" : "error";
}
