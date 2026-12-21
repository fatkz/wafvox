import { mkdirSync } from "node:fs";
import { join } from "node:path";
import type { Locator, Page } from "@playwright/test";

export const LOOK = process.env.E2E_LOOK_DIR ?? "";

export interface Variant {
  width: number;
  theme: "light" | "dark";
  deep: boolean;
  lang?: "tr";
}

export interface TourResult {
  overlays: string[];
  findings: string[];
}

const SKIPPED = /^(sign-out|menu-sign-out|lang-|theme-|nav-collapse|drawer-close)/;
const CLOSING = /^(cancel|close|back|dismiss)$/i;

function slug(text: string): string {
  return (
    text
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 60) || "root"
  );
}

export async function inspect(page: Page, scope: "page" | "overlay"): Promise<string[]> {
  return page.evaluate((mode) => {
    const findings: string[] = [];
    const width = document.documentElement.clientWidth;
    const height = window.innerHeight;
    const shown = (node: Element) => {
      const box = node.getBoundingClientRect();
      const style = getComputedStyle(node);
      return style.visibility !== "hidden" && style.display !== "none" && box.width > 1 && box.height > 1;
    };
    const describe = (node: Element) =>
      `${node.tagName.toLowerCase()}[${node.getAttribute("data-testid") ?? ""}] "${(node.textContent ?? "").trim().replace(/\s+/g, " ").slice(0, 40)}"`;
    const clipped = (node: Element, root: Element) => {
      for (let current = node.parentElement; current && current !== root; current = current.parentElement) {
        const style = getComputedStyle(current);
        if (style.overflowX !== "visible" || current.matches("pre, table, svg, [role='region']")) {
          return true;
        }
      }
      return false;
    };
    const open = [...document.querySelectorAll("dialog[open]")];
    const top = open.at(-1);
    const roots: Element[] = mode === "overlay" ? (top ? [top] : []) : [document.body];
    for (const root of roots) {
      const frame = root.getBoundingClientRect();
      if (mode === "overlay") {
        if (frame.left < -1 || frame.right > width + 1 || frame.top < -1 || frame.bottom > height + 1) {
          findings.push(
            `overlay-outside-viewport ${describe(root)} ${Math.round(frame.left)},${Math.round(frame.top)} ${Math.round(frame.width)}x${Math.round(frame.height)}`,
          );
        }
        for (const node of root.querySelectorAll("*")) {
          if (!shown(node) || node.closest(".sr-only") || node.closest("dialog") !== root) {
            continue;
          }
          if (
            node.scrollHeight > node.clientHeight + 1 &&
            node.clientHeight < Math.min(node.scrollHeight, 44) &&
            getComputedStyle(node).overflowY !== "visible" &&
            (node.textContent ?? "").trim() !== ""
          ) {
            findings.push(`squeezed ${describe(node)} ${node.clientHeight} of ${node.scrollHeight}`);
          }
          if (node.scrollWidth > node.clientWidth + 1 && getComputedStyle(node).overflowX !== "visible") {
            const cut = getComputedStyle(node).textOverflow === "ellipsis";
            if (!cut && !node.matches("pre, [role='region'], textarea, input, select")) {
              findings.push(`scrolls-sideways ${describe(node)}`);
            }
            continue;
          }
          if (clipped(node, root)) {
            continue;
          }
          const box = node.getBoundingClientRect();
          if (box.left < frame.left - 1 || box.right > frame.right + 1) {
            findings.push(`wider-than-overlay ${describe(node)}`);
          }
        }
      }
      for (const icon of root.querySelectorAll("svg")) {
        const parent = icon.parentElement;
        if (
          !parent ||
          !shown(icon) ||
          icon.closest("dialog:not([open])") ||
          icon.closest("[aria-hidden='true']:not(svg)")
        ) {
          continue;
        }
        if (parent.querySelector(":scope > input, :scope > select, :scope > textarea")) {
          continue;
        }
        if (mode === "page" && icon.closest("dialog")) {
          continue;
        }
        const place = icon.getBoundingClientRect();
        let nearest = Number.POSITIVE_INFINITY;
        for (const sibling of parent.childNodes) {
          if (sibling === icon || !(sibling.textContent ?? "").trim()) {
            continue;
          }
          if (sibling instanceof Element && !shown(sibling)) {
            continue;
          }
          const range = document.createRange();
          range.selectNodeContents(sibling);
          const text = range.getBoundingClientRect();
          if (text.width < 1 || text.bottom <= place.top || text.top >= place.bottom) {
            continue;
          }
          nearest = Math.min(nearest, Math.max(text.left - place.right, place.left - text.right, 0));
        }
        if (nearest !== Number.POSITIVE_INFINITY && nearest > 16) {
          findings.push(`icon-far ${Math.round(nearest)}px ${describe(parent)}`);
        }
      }
      for (const group of root.querySelectorAll("*")) {
        if (mode === "page" && group.closest("dialog")) {
          continue;
        }
        const buttons = [...group.children].filter(
          (node) =>
            node.matches("button, a") && /\bmin-h-9\b|\bh-9\b|\bsize-9\b/.test(node.className) && shown(node),
        );
        const first = buttons[0];
        if (!first) {
          continue;
        }
        const line = buttons.filter(
          (node) => Math.abs(node.getBoundingClientRect().top - first.getBoundingClientRect().top) < 12,
        );
        const heights = line.map((node) => node.getBoundingClientRect().height);
        if (Math.max(...heights) - Math.min(...heights) > 1) {
          findings.push(`button-heights ${line.map(describe).join(" | ")}`);
        }
      }
    }
    if (document.documentElement.scrollWidth > width + 1) {
      findings.push(`page-scrolls-sideways ${document.documentElement.scrollWidth} > ${width}`);
    }
    return [...new Set(findings)];
  }, scope);
}

async function openerKeys(page: Page, inside: boolean, shell: boolean): Promise<string[]> {
  return page.evaluate(
    ({ inside, shell }) => {
      const top = [...document.querySelectorAll("dialog[open]")].at(-1) ?? null;
      const root: Element = inside && top ? top : document.body;
      const keys: string[] = [];
      for (const node of root.querySelectorAll("button, summary")) {
        const box = node.getBoundingClientRect();
        if (box.width < 2 || box.height < 2 || (node as HTMLButtonElement).disabled) {
          continue;
        }
        if (getComputedStyle(node).visibility === "hidden") {
          continue;
        }
        if (!inside && node.closest("dialog")) {
          continue;
        }
        if (!inside && !shell && node.closest("header, aside, nav[aria-label]")) {
          continue;
        }
        if (node.getAttribute("role") === "tab" || node.getAttribute("role") === "switch") {
          continue;
        }
        const id = node.getAttribute("data-testid");
        const name = (node.getAttribute("aria-label") ?? node.textContent ?? "").trim().replace(/\s+/g, " ");
        const key = id ? `id:${id}` : name ? `name:${name}` : "";
        if (key && !keys.includes(key)) {
          keys.push(key);
        }
      }
      return keys;
    },
    { inside, shell },
  );
}

function locate(page: Page, key: string, inside: boolean): Locator {
  const root = inside ? page.locator("dialog[open]").last() : page.locator("body");
  const found = key.startsWith("id:")
    ? root.locator(`[data-testid="${key.slice(3)}"]:not(:disabled)`)
    : root.locator("button:not(:disabled), summary").filter({ hasText: key.slice(5) });
  return found.filter({ visible: true }).first();
}

function usable(key: string): boolean {
  const value = key.slice(key.indexOf(":") + 1);
  return !SKIPPED.test(value) && !CLOSING.test(value);
}

async function dialogs(page: Page): Promise<number> {
  return page.locator("dialog[open]").count();
}

async function calm(page: Page): Promise<void> {
  await page.waitForTimeout(300);
}

async function shoot(page: Page, name: string, overlay: boolean): Promise<void> {
  if (LOOK === "") {
    return;
  }
  mkdirSync(LOOK, { recursive: true });
  const path = join(LOOK, `${name}.png`);
  if (!overlay) {
    await page.screenshot({ path, fullPage: true });
    return;
  }
  const box = await page.locator("dialog[open]").last().boundingBox();
  const view = page.viewportSize();
  if (box === null || view === null) {
    await page.screenshot({ path });
    return;
  }
  const left = Math.max(0, box.x - 24);
  const top = Math.max(0, box.y - 24);
  const right = Math.min(view.width, box.x + box.width + 24);
  const bottom = Math.min(view.height, box.y + box.height + 24);
  await page.screenshot({ path, clip: { x: left, y: top, width: right - left, height: bottom - top } });
}

export async function tour(
  page: Page,
  route: string,
  variant: Variant,
  options: { ready: (page: Page) => Promise<void>; shell?: boolean },
): Promise<TourResult> {
  const tag = `${slug(route)}__${variant.width}-${variant.theme}${variant.lang ? `-${variant.lang}` : ""}`;
  const result: TourResult = { overlays: [], findings: [] };
  const note = (where: string, found: string[]) => {
    for (const finding of found) {
      result.findings.push(`${where}: ${finding}`);
    }
  };
  const visit = async () => {
    await page.goto(route);
    await options.ready(page);
    await calm(page);
  };
  await page.setViewportSize({ width: variant.width, height: 900 });
  await visit();
  const before = await dialogs(page);
  await shoot(page, `${tag}__page`, false);
  note("page", await inspect(page, "page"));
  if (before > 0) {
    result.overlays.push("initial");
    await shoot(page, `${tag}__initial`, true);
    note("initial", await inspect(page, "overlay"));
  }
  const path = new URL(page.url()).pathname;
  if (options.shell) {
    const hints = page.locator("[aria-describedby]:is(button, a)").filter({ visible: true });
    for (let index = 0; index < (await hints.count()); index += 1) {
      const trigger = hints.nth(index);
      await trigger.focus();
      const outside = await trigger.evaluate((node) => {
        const tip = document.getElementById(node.getAttribute("aria-describedby") ?? "");
        if (!tip || tip.getAttribute("role") !== "tooltip") {
          return null;
        }
        const box = tip.getBoundingClientRect();
        const width = document.documentElement.clientWidth;
        return box.width > 0 && (box.left < 0 || box.right > width)
          ? `tooltip-outside-viewport ${Math.round(box.left)}..${Math.round(box.right)} of ${width} "${(tip.textContent ?? "").trim().slice(0, 40)}"`
          : "";
      });
      if (outside === null) {
        continue;
      }
      result.overlays.push(`tooltip-${index}`);
      if (LOOK !== "") {
        mkdirSync(LOOK, { recursive: true });
        await page.screenshot({ path: join(LOOK, `${tag}__tooltip-${index}.png`) });
      }
      note(`tooltip-${index}`, outside === "" ? [] : [outside]);
    }
  }
  const home = page.url();
  const settle = async () => {
    await page.keyboard.press("Escape");
    for (let round = 0; round < 3 && (await dialogs(page)) > 0; round += 1) {
      await page.keyboard.press("Escape");
      await page.waitForTimeout(200);
    }
    await page.waitForURL(home, { timeout: 1500 }).catch(() => undefined);
    if ((await dialogs(page)) > 0 || page.url() !== home) {
      await visit();
    }
  };
  const keys = before > 0 ? [] : (await openerKeys(page, false, options.shell ?? false)).filter(usable);
  for (const key of keys) {
    await settle();
    const target = locate(page, key, false);
    if ((await target.count()) === 0) {
      continue;
    }
    const base = await dialogs(page);
    await target.click({ timeout: 1500 }).catch(() => undefined);
    await calm(page);
    if (new URL(page.url()).pathname !== path) {
      continue;
    }
    const label = slug(key.slice(key.indexOf(":") + 1));
    if ((await dialogs(page)) <= base) {
      const expanded = await target.getAttribute("aria-expanded", { timeout: 1000 }).catch(() => null);
      const kind =
        expanded === "true" ? "popup" : (await page.getByTestId("toast").count()) > 0 ? "toast" : "";
      if (kind !== "") {
        result.overlays.push(`${label}-${kind}`);
        if (LOOK !== "") {
          mkdirSync(LOOK, { recursive: true });
          await page.screenshot({ path: join(LOOK, `${tag}__${label}-${kind}.png`) });
        }
        note(`${label}-${kind}`, await inspect(page, "page"));
      }
      continue;
    }
    result.overlays.push(label);
    await shoot(page, `${tag}__${label}`, true);
    note(label, await inspect(page, "overlay"));
    if (!variant.deep) {
      continue;
    }
    const inner = (await openerKeys(page, true, true)).filter(usable).slice(0, 10);
    for (const second of inner) {
      await settle();
      await locate(page, key, false)
        .click({ timeout: 1500 })
        .catch(() => undefined);
      await calm(page);
      const level = await dialogs(page);
      const next = locate(page, second, true);
      if (level <= base || (await next.count()) === 0) {
        continue;
      }
      await next.click({ timeout: 1500 }).catch(() => undefined);
      await calm(page);
      if (new URL(page.url()).pathname !== path || (await dialogs(page)) === 0) {
        continue;
      }
      const deeper = `${label}--${slug(second.slice(second.indexOf(":") + 1))}`;
      result.overlays.push(deeper);
      await shoot(page, `${tag}__${deeper}`, true);
      note(deeper, await inspect(page, "overlay"));
    }
  }
  result.findings = [...new Set(result.findings)];
  return result;
}
