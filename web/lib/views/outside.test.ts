import assert from "node:assert/strict";
import { test } from "node:test";
import { afterOutsidePress, contains, outsidePress, rowAt } from "./outside.ts";

const PANEL = { left: 960, top: 0, right: 1440, bottom: 900 };
const REGION = { left: 280, top: 200, right: 1400, bottom: 700 };
const HEADER = { left: 240, top: 0, right: 1440, bottom: 56 };
const ROWS = [
  { key: "19", box: { left: 280, top: 240, right: 1700, bottom: 284 } },
  { key: "18", box: { left: 280, top: 284, right: 1700, bottom: 328 } },
  { key: "17", box: { left: 280, top: 328, right: 1700, bottom: 372 } },
];

const backdrop = (x: number, y: number) => ({ self: true, point: { x, y } });
const content = (x: number, y: number) => ({ self: false, point: { x, y } });

test("a box holds its left and top edge and not its right and bottom edge", () => {
  assert.equal(contains(PANEL, { x: 960, y: 0 }), true);
  assert.equal(contains(PANEL, { x: 1439.5, y: 899.5 }), true);
  assert.equal(contains(PANEL, { x: 1440, y: 10 }), false);
  assert.equal(contains(PANEL, { x: 1000, y: 900 }), false);
  assert.equal(contains(PANEL, { x: 959, y: 10 }), false);
});

test("a press that starts and ends on the page beside the panel is an outside press", () => {
  assert.equal(outsidePress(PANEL, backdrop(300, 400), backdrop(300, 400)), true);
  assert.equal(outsidePress(PANEL, backdrop(300, 400), backdrop(310, 396)), true);
});

test("a press inside the panel, on its controls or on its own edge is not an outside press", () => {
  assert.equal(outsidePress(PANEL, content(1100, 300), content(1100, 300)), false);
  assert.equal(outsidePress(PANEL, backdrop(960, 300), backdrop(960, 300)), false);
  assert.equal(outsidePress(PANEL, backdrop(1435, 880), backdrop(1435, 880)), false);
});

test("a dialog opened from the panel takes its own presses, also beside the panel", () => {
  assert.equal(outsidePress(PANEL, content(500, 400), content(500, 400)), false);
});

test("selecting text in the panel and letting go beside it is not an outside press", () => {
  assert.equal(outsidePress(PANEL, content(1000, 300), backdrop(700, 300)), false);
  assert.equal(outsidePress(PANEL, backdrop(700, 300), content(1000, 300)), false);
  assert.equal(outsidePress(PANEL, backdrop(700, 300), backdrop(1000, 300)), false);
});

test("a release without a press that began on the page is not an outside press", () => {
  assert.equal(outsidePress(PANEL, null, backdrop(300, 400)), false);
});

test("an outside press on an event row names that row", () => {
  assert.equal(rowAt({ x: 400, y: 300 }, ROWS, [REGION], [HEADER]), "18");
  assert.equal(rowAt({ x: 400, y: 240 }, ROWS, [REGION], [HEADER]), "19");
  assert.equal(rowAt({ x: 400, y: 371 }, ROWS, [REGION], [HEADER]), "17");
});

test("a press beside the rows, or on a part of a row that is scrolled out of view, names no row", () => {
  assert.equal(rowAt({ x: 400, y: 500 }, ROWS, [REGION], [HEADER]), null);
  assert.equal(rowAt({ x: 250, y: 300 }, ROWS, [REGION], [HEADER]), null);
  assert.equal(rowAt({ x: 1420, y: 300 }, ROWS, [REGION], [HEADER]), null);
  const scrolled = ROWS.map((row) => ({
    key: row.key,
    box: { ...row.box, top: row.box.top - 230, bottom: row.box.bottom - 230 },
  }));
  const region = { ...REGION, top: -30, bottom: 470 };
  assert.equal(rowAt({ x: 400, y: 30 }, scrolled, [region], [HEADER]), null);
  assert.equal(rowAt({ x: 400, y: 80 }, scrolled, [region], [HEADER]), "18");
  assert.equal(rowAt({ x: 400, y: 30 }, scrolled, [region], []), "19");
});

test("an outside press closes the panel unless it lands on another event, which opens instead", () => {
  assert.equal(afterOutsidePress("19", null), "");
  assert.equal(afterOutsidePress("19", "18"), "18");
  assert.equal(afterOutsidePress("19", "19"), "");
});
