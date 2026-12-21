import type { Restriction, RestrictionState } from "../api/types.ts";

export const MOVING_LIMIT = 10;

const MOVING: ReadonlySet<RestrictionState> = new Set(["requested", "revoking"]);

export async function refreshMoving(
  list: Restriction[],
  read: (id: string) => Promise<Restriction>,
): Promise<Restriction[]> {
  const moving = list.filter((item) => MOVING.has(item.state)).slice(0, MOVING_LIMIT);
  if (moving.length === 0) {
    return list;
  }
  const fresh = await Promise.all(moving.map((item) => read(item.id).catch(() => item)));
  const byId = new Map(fresh.map((item) => [item.id, item]));
  return list.map((item) => byId.get(item.id) ?? item);
}
