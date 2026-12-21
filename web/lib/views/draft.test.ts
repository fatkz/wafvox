import assert from "node:assert/strict";
import { test } from "node:test";
import { commitDraft, draftText, editDraft } from "./draft.ts";
import type { UrlDraft } from "./draft.ts";

type Fields = "route" | "reason";
const none: UrlDraft<Fields> | null = null;
const url = (route: string, reason: string) => ({ route, reason });

test("fields follow the address until the user types, and typing survives the address catching up", () => {
  assert.deepEqual(draftText(none, url("", "PAGE_RANGE")), url("", "PAGE_RANGE"));
  const typed = editDraft(none, url("", "PAGE_RANGE"), { reason: "SECURITY_XSS" });
  assert.deepEqual(draftText(typed, url("", "PAGE_RANGE")), url("", "SECURITY_XSS"));
  const both = editDraft(typed, url("", "PAGE_RANGE"), { route: "search-v1" });
  assert.deepEqual(draftText(both, url("", "PAGE_RANGE")), url("search-v1", "SECURITY_XSS"));
});

test("text typed between Apply and the navigation settling is kept", () => {
  const before = url("", "PAGE_RANGE");
  const applied = url("search-v1", "SECURITY_XSS");
  const committed = commitDraft(editDraft(none, before, applied), before, applied);
  assert.deepEqual(draftText(committed, before), applied);
  const typedWhilePending = editDraft(committed, before, { route: "search-v12" });
  assert.deepEqual(draftText(typedWhilePending, before), url("search-v12", "SECURITY_XSS"));
  assert.deepEqual(draftText(typedWhilePending, applied), url("search-v12", "SECURITY_XSS"));
  assert.deepEqual(draftText(committed, applied), applied);
});

test("two applies in a row keep the fields through every address they pass", () => {
  const start = url("", "");
  const first = url("a", "");
  const second = url("a", "B");
  let draft = commitDraft(none, start, first);
  draft = commitDraft(draft, start, second);
  for (const shown of [start, first, second]) {
    assert.deepEqual(draftText(draft, shown), second);
  }
  const later = commitDraft(draft, second, url("", ""));
  assert.deepEqual(later.keys.length, 2);
  assert.deepEqual(draftText(later, first), first);
});

test("an address the user did not ask for replaces what was typed", () => {
  const typed = editDraft(none, url("", ""), { route: "login" });
  assert.deepEqual(draftText(typed, url("", "PAGE_RANGE")), url("", "PAGE_RANGE"));
  const again = editDraft(typed, url("", "PAGE_RANGE"), { route: "x" });
  assert.deepEqual(draftText(again, url("", "PAGE_RANGE")), url("x", "PAGE_RANGE"));
  assert.deepEqual(draftText(again, url("", "")), url("", ""));
});

test("clearing empties the fields at once and stays empty when the address follows", () => {
  const shown = url("search-v1", "SECURITY_XSS");
  const cleared = commitDraft(editDraft(none, shown, { reason: "NO_SUCH_REASON" }), shown, url("", ""));
  assert.deepEqual(draftText(cleared, shown), url("", ""));
  assert.deepEqual(draftText(cleared, url("", "")), url("", ""));
});
