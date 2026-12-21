import type { Page } from "@playwright/test";

export interface RowReport {
  rows: number;
  controls: number;
  findings: string[];
}

export async function fieldRows(page: Page): Promise<RowReport> {
  return page.evaluate(() => {
    const findings: string[] = [];
    const shown = (node: Element) => {
      const box = node.getBoundingClientRect();
      return getComputedStyle(node).visibility !== "hidden" && box.width > 1 && box.height > 1;
    };
    const describe = (node: Element) =>
      `${node.tagName.toLowerCase()}[${node.getAttribute("data-testid") ?? ""}] "${(node.textContent ?? "").trim().slice(0, 30)}"`;
    const centre = (node: Element) => {
      const box = node.getBoundingClientRect();
      return (box.top + box.bottom) / 2;
    };
    const rows = [...document.querySelectorAll("[data-field-row]")].filter(shown);
    let controls = 0;
    for (const row of rows) {
      const bounds = row.getBoundingClientRect();
      const lines = new Map<number, Element[]>();
      for (const cell of row.children) {
        if (!shown(cell)) {
          continue;
        }
        const control = cell.querySelector(":scope > [data-slot='control']");
        if (control === null) {
          findings.push(`cell-without-control ${describe(cell)}`);
          continue;
        }
        const box = cell.getBoundingClientRect();
        if (box.left < bounds.left - 1 || box.right > bounds.right + 1) {
          findings.push(`cell-outside-row ${describe(cell)}`);
        }
        const line = Math.round(box.top);
        lines.set(line, [...(lines.get(line) ?? []), control]);
      }
      for (const line of lines.values()) {
        const tops = line.map((control) => control.getBoundingClientRect().top);
        if (Math.max(...tops) - Math.min(...tops) > 1) {
          findings.push(`controls-not-level ${line.map(describe).join(" | ")}`);
        }
        const single = line.flatMap((control) => {
          if (control.matches("textarea")) {
            return [];
          }
          if (control.matches("input, select")) {
            return [control];
          }
          const actions = [...control.querySelectorAll("button, a[href]")].filter(shown);
          const top = Math.min(...actions.map((action) => action.getBoundingClientRect().top));
          return actions.filter((action) => action.getBoundingClientRect().top - top <= 1);
        });
        controls += single.length;
        const first = single[0];
        if (first === undefined) {
          continue;
        }
        for (const other of single.slice(1)) {
          if (Math.abs(centre(other) - centre(first)) > 1) {
            findings.push(`centre-off ${describe(other)} against ${describe(first)}`);
          }
          const difference = other.getBoundingClientRect().height - first.getBoundingClientRect().height;
          if (Math.abs(difference) > 1) {
            findings.push(`height-off ${describe(other)} against ${describe(first)}`);
          }
        }
      }
    }
    return { rows: rows.length, controls, findings };
  });
}
