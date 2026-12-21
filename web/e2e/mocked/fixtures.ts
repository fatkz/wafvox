import { expect, test as base } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import { Backend } from "./backend";

export const FIREWALLS = "/panel/integrations/firewalls";
export const RESTRICTIONS = "/panel/restrictions";

export const test = base.extend<{ backend: Backend; problems: string[] }>({
  backend: [
    async ({ context, baseURL }, provide) => {
      const backend = new Backend(context, baseURL ?? "");
      await backend.install();
      await provide(backend);
    },
    { auto: true },
  ],
  problems: [
    async ({ page }, provide) => {
      const problems: string[] = [];
      page.on("pageerror", (error) => problems.push(`pageerror: ${error.message}`));
      page.on("console", (message) => {
        const text = message.text();
        if (message.type() === "error" && !text.includes("Failed to load resource")) {
          problems.push(`console: ${text}`);
        }
      });
      await provide(problems);
      expect(problems, "browser console must show no error or CSP violation").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };

export async function tabTo(page: Page, target: Locator, limit = 60): Promise<void> {
  for (let presses = 0; presses < limit; presses += 1) {
    if (await target.evaluate((node) => node === document.activeElement)) {
      return;
    }
    await page.keyboard.press("Tab");
  }
  await expect(target, "keyboard focus must reach the target").toBeFocused();
}

interface Finding {
  rule: string;
  detail: string;
}

export async function audit(page: Page): Promise<Finding[]> {
  await page.evaluate(async () => {
    const running = document.getAnimations().filter((animation) => animation instanceof CSSTransition);
    await Promise.all(running.map((animation) => animation.finished.catch(() => undefined)));
  });
  return page.evaluate(() => {
    const findings: { rule: string; detail: string }[] = [];
    const describe = (node: Element) =>
      `${node.tagName.toLowerCase()}${node.id ? `#${node.id}` : ""}[${node.getAttribute("data-testid") ?? ""}] "${(node.textContent ?? "").trim().slice(0, 40)}"`;
    const report = (rule: string, node: Element, extra = "") =>
      findings.push({ rule, detail: `${describe(node)} ${extra}`.trim() });
    const visible = (node: Element) => {
      const style = getComputedStyle(node);
      const box = node.getBoundingClientRect();
      return style.visibility !== "hidden" && style.display !== "none" && box.width > 1 && box.height > 1;
    };
    const hidden = (node: Element) => node.closest("[aria-hidden='true'], [hidden]") !== null;
    const byIds = (value: string | null) =>
      (value ?? "")
        .split(/\s+/)
        .filter(Boolean)
        .map((id) => document.getElementById(id));
    const name = (node: Element): string => {
      const labelled = byIds(node.getAttribute("aria-labelledby"))
        .map((item) => item?.textContent ?? "")
        .join(" ")
        .trim();
      if (labelled) {
        return labelled;
      }
      const aria = node.getAttribute("aria-label")?.trim();
      if (aria) {
        return aria;
      }
      if (
        node instanceof HTMLInputElement ||
        node instanceof HTMLSelectElement ||
        node instanceof HTMLTextAreaElement
      ) {
        const labels = [...(node.labels ?? [])]
          .map((label) => label.textContent ?? "")
          .join(" ")
          .trim();
        return labels;
      }
      return (node.textContent ?? "").trim() || (node.getAttribute("title") ?? "").trim();
    };

    if (!document.documentElement.lang) {
      report("html-lang", document.documentElement);
    }
    if (!document.title.trim()) {
      report("document-title", document.documentElement);
    }
    if (document.querySelectorAll("main").length !== 1) {
      findings.push({ rule: "landmark-one-main", detail: String(document.querySelectorAll("main").length) });
    }
    if (document.querySelectorAll("h1").length !== 1) {
      findings.push({ rule: "page-has-one-h1", detail: String(document.querySelectorAll("h1").length) });
    }
    const ids = new Map<string, number>();
    for (const node of document.querySelectorAll("[id]")) {
      ids.set(node.id, (ids.get(node.id) ?? 0) + 1);
    }
    for (const [id, count] of ids) {
      if (count > 1) {
        findings.push({ rule: "duplicate-id", detail: id });
      }
    }
    for (const node of document.querySelectorAll("img")) {
      if (!node.hasAttribute("alt")) {
        report("image-alt", node);
      }
    }
    for (const node of document.querySelectorAll(
      "input, select, textarea, button, a[href], [role='button'], [tabindex='0']",
    )) {
      if (hidden(node) || !visible(node)) {
        continue;
      }
      if (node instanceof HTMLInputElement && node.type === "hidden") {
        continue;
      }
      if (
        node.getAttribute("tabindex") === "0" &&
        !node.matches("input, select, textarea, button, a[href]")
      ) {
        if (!node.getAttribute("aria-label") && !node.getAttribute("aria-labelledby")) {
          report("scrollable-region-name", node);
        }
        continue;
      }
      if (!name(node)) {
        report("accessible-name", node);
      }
      const box = node.getBoundingClientRect();
      if (
        node.matches("button, select, input:not([type='checkbox']):not([type='radio']), textarea") &&
        (box.height < 24 || box.width < 24)
      ) {
        report("target-size", node, `${Math.round(box.width)}x${Math.round(box.height)}`);
      }
    }
    for (const node of document.querySelectorAll("[tabindex]")) {
      if (Number(node.getAttribute("tabindex")) > 0) {
        report("tabindex-positive", node);
      }
    }
    for (const attribute of ["aria-describedby", "aria-labelledby"]) {
      for (const node of document.querySelectorAll(`[${attribute}]`)) {
        if (byIds(node.getAttribute(attribute)).some((item) => item === null)) {
          report("aria-reference", node, attribute);
        }
      }
    }
    for (const node of document.querySelectorAll("label[for]")) {
      if (!document.getElementById(node.getAttribute("for") ?? "")) {
        report("label-target", node);
      }
    }
    for (const node of document.querySelectorAll("dialog[open], nav, [role='group'], [role='region']")) {
      if (!name(node) || (!node.getAttribute("aria-label") && !node.getAttribute("aria-labelledby"))) {
        report("region-name", node);
      }
    }
    for (const node of document.querySelectorAll("fieldset")) {
      if (!node.querySelector("legend")?.textContent?.trim()) {
        report("fieldset-legend", node);
      }
    }
    for (const node of document.querySelectorAll("table")) {
      if (!node.querySelector("caption") && !node.getAttribute("aria-label")) {
        report("table-caption", node);
      }
    }
    for (const node of document.querySelectorAll("input[type='password']")) {
      if (!(node as HTMLInputElement).autocomplete) {
        report("password-autocomplete", node);
      }
    }

    const canvas = document.createElement("canvas");
    canvas.width = 1;
    canvas.height = 1;
    const paint = canvas.getContext("2d", { willReadFrequently: true });
    const rgba = (color: string): [number, number, number, number] => {
      if (!paint) {
        return [0, 0, 0, 1];
      }
      paint.clearRect(0, 0, 1, 1);
      paint.fillStyle = "rgba(0,0,0,0)";
      paint.fillStyle = color;
      paint.fillRect(0, 0, 1, 1);
      const data = paint.getImageData(0, 0, 1, 1).data;
      return [data[0] ?? 0, data[1] ?? 0, data[2] ?? 0, (data[3] ?? 255) / 255];
    };
    const over = (
      top: [number, number, number, number],
      bottom: [number, number, number],
    ): [number, number, number] => [
      top[0] * top[3] + bottom[0] * (1 - top[3]),
      top[1] * top[3] + bottom[1] * (1 - top[3]),
      top[2] * top[3] + bottom[2] * (1 - top[3]),
    ];
    const luminance = (color: [number, number, number]) => {
      const channel = (value: number) => {
        const unit = value / 255;
        return unit <= 0.03928 ? unit / 12.92 : ((unit + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * channel(color[0]) + 0.7152 * channel(color[1]) + 0.0722 * channel(color[2]);
    };
    const backdrop = (node: Element): [number, number, number] => {
      const layers: [number, number, number, number][] = [];
      for (let current: Element | null = node; current; current = current.parentElement) {
        const layer = rgba(getComputedStyle(current).backgroundColor);
        if (layer[3] > 0) {
          layers.push(layer);
          if (layer[3] >= 1) {
            break;
          }
        }
      }
      let base: [number, number, number] = [255, 255, 255];
      for (const layer of layers.reverse()) {
        base = over(layer, base);
      }
      return base;
    };
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const seen = new Set<Element>();
    while (walker.nextNode()) {
      const text = walker.currentNode;
      const node = text.parentElement;
      if (!node || seen.has(node) || !(text.textContent ?? "").trim()) {
        continue;
      }
      seen.add(node);
      if (
        hidden(node) ||
        !visible(node) ||
        node.closest("option, [disabled], [aria-disabled='true'], fieldset[disabled]")
      ) {
        continue;
      }
      const style = getComputedStyle(node);
      if (style.clipPath !== "none" || style.clip !== "auto" || Number(style.opacity) === 0) {
        continue;
      }
      const background = backdrop(node);
      const foreground = over(rgba(style.color), background);
      const light = Math.max(luminance(foreground), luminance(background));
      const dark = Math.min(luminance(foreground), luminance(background));
      const ratio = (light + 0.05) / (dark + 0.05);
      const size = Number.parseFloat(style.fontSize);
      const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
      if (ratio < (large ? 3 : 4.5)) {
        report(
          "color-contrast",
          node,
          `${ratio.toFixed(2)} ${style.color} on rgb(${background.map(Math.round).join(",")})`,
        );
      }
    }
    if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
      findings.push({
        rule: "horizontal-overflow",
        detail: `${document.documentElement.scrollWidth} > ${document.documentElement.clientWidth}`,
      });
    }
    return findings;
  });
}

export async function expectAccessible(page: Page): Promise<void> {
  await expect(page).toHaveTitle(/\S/);
  expect(await audit(page), "accessibility audit").toEqual([]);
}
