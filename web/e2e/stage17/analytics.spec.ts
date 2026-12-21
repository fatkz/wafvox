import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import type { Page } from "@playwright/test";
import { settled } from "../mocked/sample";
import { check, keyboardTo, need, prefer, shot, signIn, sweep, watch } from "../stage14/support";

interface Seed {
  org_id: string;
  site_id: string;
  hostname: string;
  route_id: string;
  minute: string;
  allowed: number;
  validation: number;
  security: number;
  refused: number;
  requests: number;
}

function seed(): Seed {
  return JSON.parse(readFileSync(need("E2E_SEED_FILE"), "utf8")) as Seed;
}

function window(data: Seed): { from: string; to: string; path: string } {
  const from = data.minute;
  const to = new Date(new Date(from).getTime() + 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  return { from, to, path: `/app/analytics?${new URLSearchParams({ from, to }).toString()}` };
}

function row(page: Page, table: string, text: string) {
  return page.getByTestId(table).getByRole("row").filter({ hasText: text });
}

test(
  "the owner reads analytics that match the traffic sent through the lab agent and drills into events",
  { tag: "@analytics" },
  async ({ page, context, baseURL }) => {
    const seen = watch(page);
    const data = seed();
    const range = window(data);
    await prefer(context, baseURL, { theme: "light", lang: "en" });
    await page.setViewportSize({ width: 1440, height: 900 });
    await signIn(page, need("E2E_EMAIL"), need("E2E_PASSWORD"), range.path);
    await settled(page);
    await expect(page.getByTestId("page-title")).toHaveText("Analytics");

    await test.step("the tiles and the outcome breakdown equal the requests that were sent", async () => {
      await expect(page.getByTestId("tile-requests")).toContainText(String(data.requests));
      await expect(page.getByTestId("tile-refusals")).toContainText(String(data.refused));
      await expect(row(page, "table-outcomes", "Allowed")).toContainText(String(data.allowed));
      await expect(row(page, "table-outcomes", "Refused by validation")).toContainText(
        String(data.validation),
      );
      await expect(row(page, "table-outcomes", "Security rule refusal")).toContainText(String(data.security));
      await expect(page.getByTestId("chart-outcomes")).toBeVisible();
      await check(page, "analytics-overview");
    });

    await test.step("the route, site, reasons, families and sources tables match the refusal records", async () => {
      const route = row(page, "table-routes", data.route_id);
      await expect(route).toHaveCount(1);
      await expect(route.getByRole("cell").nth(2)).toHaveText(String(data.requests));
      await expect(route.getByRole("cell").nth(3)).toHaveText(String(data.refused));
      await expect(row(page, "table-sites", data.hostname).getByRole("cell").nth(1)).toHaveText(
        String(data.requests),
      );
      await expect(row(page, "table-reasons", "PAGE_RANGE").getByRole("cell").nth(2)).toHaveText(
        String(data.validation),
      );
      await expect(row(page, "table-reasons", "SECURITY_XSS").getByRole("cell").nth(2)).toHaveText(
        String(data.security),
      );
      await expect(page.getByTestId("table-reasons").getByRole("row")).toHaveCount(3);
      await expect(row(page, "table-families", "Contract validation").getByRole("cell").nth(1)).toHaveText(
        String(data.validation),
      );
      await expect(row(page, "table-families", "Other security rule").getByRole("cell").nth(1)).toHaveText(
        String(data.security),
      );
      await expect(row(page, "table-attacked", data.route_id).getByRole("cell").nth(2)).toHaveText(
        String(data.security),
      );
      const listed = (await (
        await page.request.get(
          `/api/v1/orgs/${data.org_id}/events?limit=200&from=${range.from}&to=${range.to}`,
        )
      ).json()) as { items: { client_address: string; action: string }[] };
      const addresses = [
        ...new Set(listed.items.filter((item) => item.action !== "allow").map((item) => item.client_address)),
      ];
      expect(addresses).toHaveLength(1);
      const sources = page.getByTestId("table-sources").getByRole("row");
      await expect(sources).toHaveCount(2);
      await expect(sources.nth(1)).toContainText(addresses[0] ?? "");
      await expect(sources.nth(1).getByRole("cell").nth(1)).toHaveText(String(data.refused));
    });

    await test.step("tables sort with the keyboard", async () => {
      const header = page.getByTestId("table-reasons").getByRole("button", { name: /Refusals/ });
      await keyboardTo(page, header);
      await page.keyboard.press("Enter");
      await expect(
        page.getByTestId("table-reasons").getByRole("columnheader", { name: /Refusals/ }),
      ).toHaveAttribute("aria-sort", "descending");
      await expect(page.getByTestId("table-reasons").getByRole("row").nth(1)).toContainText("PAGE_RANGE");
      await page.keyboard.press("Enter");
      await expect(page.getByTestId("table-reasons").getByRole("row").nth(1)).toContainText("SECURITY_XSS");
    });

    await test.step("the families table downloads as well-formed CSV with the same figures", async () => {
      const waiting = page.waitForEvent("download");
      await page.getByTestId("csv-families").click();
      const download = await waiting;
      expect(download.suggestedFilename()).toMatch(/^analytics-family-.*\.csv$/);
      const text = readFileSync((await download.path()) ?? "", "utf8");
      const lines = text.trim().split(/\r?\n/);
      expect(lines[0]).toBe(
        "family,top_rule,refusals,share,security,validation,policy,restriction,sources,routes,rules,first_at,last_at",
      );
      expect(lines).toHaveLength(3);
      const byFamily = Object.fromEntries(
        lines.slice(1).map((line) => [line.split(",")[0], line.split(",")[2]]),
      );
      expect(byFamily).toEqual({ contract: String(data.validation), security_other: String(data.security) });
    });

    await test.step("the comparison can be switched off and on", async () => {
      await expect(page.getByTestId("tile-requests")).toContainText("previous period");
      await page.getByTestId("analytics-compare").click();
      await expect(page).toHaveURL(/compare=off/);
      await expect(page.getByTestId("tile-requests")).not.toContainText("previous period");
      await page.getByTestId("analytics-compare").click();
      await expect(page.getByTestId("tile-requests")).toContainText("previous period");
    });

    await test.step("a reason row opens the events screen with the matching filters", async () => {
      await row(page, "table-reasons", "PAGE_RANGE").getByRole("link", { name: "PAGE_RANGE" }).click();
      await expect(page).toHaveURL(/\/app\/events\?/);
      const url = new URL(page.url());
      expect(url.searchParams.get("reason")).toBe("PAGE_RANGE");
      expect(url.searchParams.get("origin")).toBe("validation");
      expect(url.searchParams.get("from")).toBe(range.from);
      expect(url.searchParams.get("to")).toBe(range.to);
      await settled(page);
      await expect(page.getByTestId("events-table").getByRole("row")).toHaveCount(data.validation + 1);
      await shot(page, "analytics-drill-events");
    });

    await test.step("the screen fits every width in both themes and reads Turkish", async () => {
      await sweep(page, context, baseURL, [
        { name: "analytics", path: range.path, title: "analytics.title" },
      ]);
    });
    expect(seen.problems).toEqual([]);
  },
);
