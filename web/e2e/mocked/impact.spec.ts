import { expect, test as base } from "./fixtures";
import { Workspace, settled } from "./sample";

const test = base.extend<{ workspace: Workspace }>({
  workspace: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      await backend.signIn();
      await provide(workspace);
    },
    { auto: true },
  ],
});

test("the publish impact card shows changed decisions, reliable samples, sessions and tasks", async ({
  page,
}) => {
  await page.goto("/app/endpoints?view=versions");
  await settled(page);
  const card = page.getByTestId("publish-impact");
  await expect(card).toBeVisible();
  await expect(card.getByTestId("impact-changed")).toContainText("3");
  await expect(card.getByTestId("impact-a2r")).toContainText("2");
  await expect(card.getByTestId("impact-r2a")).toContainText("1");
  await expect(card.getByTestId("impact-reliable")).toContainText("12");
  await expect(card.getByTestId("impact-masked")).toContainText("3");
  await expect(card.getByTestId("impact-evaluated")).toContainText("15");
  await expect(card.getByTestId("impact-sessions")).toContainText("2");
  await expect(card.getByTestId("impact-tasks")).toContainText("1");
  await expect(card.getByTestId("impact-partial")).not.toBeVisible();
});
