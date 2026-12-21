import type { AiLimits, AiSampling, AiSettingsUpdate } from "../api/types.ts";

export const START_SAMPLING: AiSampling = {
  enabled: true,
  random_per_million: 10_000,
  uncertain_per_million: 1_000_000,
  per_minute: 30,
  queue: 256,
};

const CAP = /^\d{1,6}(\.\d{1,9})?$/;

export function startCandidate(
  settings: { provider: string; external_calls: boolean },
  connections: readonly { kind: string; configured: boolean }[],
): string | null {
  const usable = connections.filter((connection) => connection.configured);
  if (settings.external_calls && usable.some((connection) => connection.kind === settings.provider)) {
    return null;
  }
  return usable[0]?.kind ?? null;
}

export function startUpdate(
  settings: { required_acknowledgement: string; sampling: AiSampling; limits: AiLimits },
  kind: string,
  cap: string,
): AiSettingsUpdate {
  return {
    provider: kind,
    external_calls: true,
    acknowledgement: settings.required_acknowledgement,
    privacy_confirmed: true,
    draft_assist: true,
    traffic_review: true,
    monthly_cap: cap.trim(),
    sampling: settings.sampling.enabled ? settings.sampling : START_SAMPLING,
    limits: settings.limits,
  };
}

export function capValid(text: string): boolean {
  const amount = text.trim();
  return CAP.test(amount) && Number(amount) > 0;
}
