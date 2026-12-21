import assert from "node:assert/strict";
import { test } from "node:test";
import { MOVING_LIMIT, refreshMoving } from "./actions.ts";
import type { Restriction, RestrictionState } from "../api/types.ts";

const row = (id: string, state: RestrictionState) => ({ id, state }) as unknown as Restriction;

test("rows that are still moving are read once each so their state can advance", async () => {
  const asked: string[] = [];
  const list = [row("a", "active"), row("b", "revoking"), row("c", "requested"), row("d", "revoked")];
  const out = await refreshMoving(list, async (id) => {
    asked.push(id);
    return row(id, id === "b" ? "revoked" : "active");
  });
  assert.deepEqual(asked.sort(), ["b", "c"]);
  assert.deepEqual(
    out.map((r) => [r.id, r.state]),
    [
      ["a", "active"],
      ["b", "revoked"],
      ["c", "active"],
      ["d", "revoked"],
    ],
  );
});

test("a failed read keeps the listed row and the number of reads is bounded", async () => {
  const list = Array.from({ length: MOVING_LIMIT + 5 }, (_, i) => row("r" + i, "revoking"));
  let reads = 0;
  const out = await refreshMoving(list, async (id) => {
    reads++;
    if (id === "r0") {
      throw new Error("agent unreachable");
    }
    return row(id, "revoked");
  });
  assert.equal(reads, MOVING_LIMIT);
  assert.equal(out[0]?.state, "revoking");
  assert.equal(out[1]?.state, "revoked");
  assert.equal(out[MOVING_LIMIT + 1]?.state, "revoking");
  assert.equal(out.length, list.length);
});

test("nothing is read when no row is moving", async () => {
  let reads = 0;
  const list = [row("a", "active"), row("b", "expired")];
  const out = await refreshMoving(list, async (id) => {
    reads++;
    return row(id, "active");
  });
  assert.equal(reads, 0);
  assert.equal(out, list);
});
