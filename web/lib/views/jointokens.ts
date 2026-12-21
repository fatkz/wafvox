export const JOIN_LABEL_MAX = 80;
export const JOIN_HOURS_MAX = 2160;
export const JOIN_USES_MAX = 10000;

export interface JoinTokenForm {
  label: string;
  hours: string;
  maxUses: string;
}

export type JoinTokenRequest =
  | { ok: true; body: { label: string; expires_in_hours: number; max_uses?: number } }
  | { ok: false; problems: { label?: true; hours?: true; maxUses?: true } };

function whole(raw: string, max: number): number | null {
  const text = raw.trim();
  if (!/^[1-9][0-9]{0,5}$/.test(text)) {
    return null;
  }
  const value = Number(text);
  return value <= max ? value : null;
}

export function joinTokenRequest(form: JoinTokenForm): JoinTokenRequest {
  const label = form.label.trim();
  const hours = whole(form.hours, JOIN_HOURS_MAX);
  const uses = form.maxUses.trim() === "" ? undefined : whole(form.maxUses, JOIN_USES_MAX);
  const problems: { label?: true; hours?: true; maxUses?: true } = {};
  if (label === "" || [...label].length > JOIN_LABEL_MAX || /\p{C}/u.test(label)) {
    problems.label = true;
  }
  if (hours === null) {
    problems.hours = true;
  }
  if (uses === null) {
    problems.maxUses = true;
  }
  if (hours === null || uses === null || problems.label) {
    return { ok: false, problems };
  }
  return {
    ok: true,
    body:
      uses === undefined
        ? { label, expires_in_hours: hours }
        : { label, expires_in_hours: hours, max_uses: uses },
  };
}

export function tokenTone(status: string): "allow" | "block" | "neutral" {
  if (status === "active") {
    return "allow";
  }
  return status === "revoked" ? "block" : "neutral";
}

export function agentOrigin(agent: {
  origin?: { kind: string; label: string | null; join_token_id?: string | null } | null;
}): {
  kind: string;
  label: string;
} {
  return { kind: agent.origin?.kind ?? "enrollment", label: agent.origin?.label ?? "" };
}
