import { readFileSync } from "node:fs";
import { EMAIL, ORG, PASSWORD } from "./backend";
import { expect, expectAccessible, test as base } from "./fixtures";
import { MailMock } from "./mail";
import { Workspace, settled } from "./sample";
import { TeamMock } from "./team";

const english = JSON.parse(readFileSync("locales/en.json", "utf8")) as Record<string, string>;
const turkish = JSON.parse(readFileSync("locales/tr.json", "utf8")) as Record<string, string>;
const text = (key: string) => english[key] ?? key;

const test = base.extend<{ mail: MailMock }>({
  mail: [
    async ({ context, backend }, provide) => {
      const workspace = new Workspace();
      await workspace.install(context);
      const team = new TeamMock();
      await team.install(context);
      const mail = new MailMock(backend);
      await mail.install(context);
      await backend.signIn();
      await provide(mail);
    },
    { auto: true },
  ],
});

test("an owner connects a mail server with a password after re-authentication and the password stays hidden", async ({
  page,
  mail,
}) => {
  await page.goto("/app/settings");
  await settled(page);
  await page.getByTestId("tab-mail").click();
  const panel = page.getByTestId("mail-panel");
  await expect(panel.getByTestId("mail-status")).toContainText(text("mail.unconfiguredLead"));
  await expect(panel.getByTestId("mail-test")).toHaveCount(0);
  await expect(panel.getByTestId("mail-remove")).toHaveCount(0);
  await expect(panel).toContainText(text("mail.portHint"));

  await panel.getByTestId("mail-host").fill("smtp.example.com");
  await panel.getByTestId("mail-port").fill("8025");
  await panel.getByTestId("mail-from-address").fill("nobody");
  await panel.getByTestId("mail-save").click();
  await expect(panel).toContainText(text("mail.problem.port"));
  await expect(panel).toContainText(text("mail.problem.from_address"));
  expect(mail.find("PUT", /^mail$/)).toHaveLength(0);

  await panel.getByTestId("mail-port").fill("587");
  await panel.getByTestId("mail-security").selectOption("none");
  await expect(panel).toContainText(text("mail.noneHint"));
  await panel.getByTestId("mail-security").selectOption("starttls");
  await expect(panel).not.toContainText(text("mail.noneHint"));
  await panel.getByTestId("mail-username").fill("relay");
  await panel.getByTestId("mail-password").fill("s3cret-pass");
  await panel.getByTestId("mail-from-address").fill("waf@example.com");
  await panel.getByTestId("mail-from-name").fill("Example WAF");
  await panel.getByTestId("mail-save").click();

  const reauth = page.getByTestId("reauth-dialog");
  await expect(reauth).toBeVisible();
  await reauth.getByTestId("reauth-password").fill(PASSWORD);
  await reauth.getByTestId("reauth-submit").click();
  await expect(page.getByTestId("toast")).toContainText(text("mail.saved"));
  const puts = mail.find("PUT", /^mail$/);
  expect(puts).toHaveLength(2);
  expect(puts[1]?.body).toEqual({
    host: "smtp.example.com",
    port: 587,
    security: "starttls",
    username: "relay",
    password: "s3cret-pass",
    from_address: "waf@example.com",
    from_name: "Example WAF",
    revision: 0,
  });
  await expect(panel.getByTestId("mail-password-state")).toContainText(text("mail.passwordStored"));
  await expect(panel.getByTestId("mail-password")).toHaveCount(0);
  await expect(panel.getByTestId("mail-status")).toContainText(text("mail.lastNone"));
  expect(await page.content()).not.toContain("s3cret-pass");

  await panel.getByTestId("mail-password-replace").click();
  await expect(panel.getByTestId("mail-password")).toHaveValue("");
  await expect(panel).toContainText(text("mail.passwordKeepHint"));
  await panel.getByTestId("mail-password-keep").click();
  await panel.getByTestId("mail-password-remove").click();
  await expect(panel).toContainText(text("mail.passwordRemoving"));
  await panel.getByTestId("mail-save").click();
  await expect(page.getByTestId("toast").last()).toContainText(text("mail.saved"));
  expect(mail.find("PUT", /^mail$/).at(-1)?.body).toEqual({
    host: "smtp.example.com",
    port: 587,
    security: "starttls",
    username: "relay",
    password: "",
    from_address: "waf@example.com",
    from_name: "Example WAF",
    revision: 1,
  });
  await expect(panel.getByTestId("mail-password")).toBeVisible();
  await expect(panel.getByTestId("mail-password-state")).toHaveCount(0);
  await expectAccessible(page);
});

test("a server error is shown with its short text", async ({ page, mail }) => {
  mail.seed();
  await page.goto("/app/settings?tab=mail");
  await settled(page);
  const panel = page.getByTestId("mail-panel");
  await panel.getByTestId("mail-host").fill("127.0.0.1");
  await panel.getByTestId("mail-save").click();
  await expect(panel.getByTestId("mail-error")).toContainText(text("error.MAIL_ADDRESS_REFUSED"));
  await expect(panel.getByTestId("mail-error")).toHaveAttribute("data-code", "MAIL_ADDRESS_REFUSED");
});

test("a test mail goes to the own address and a failure shows the short reason", async ({ page, mail }) => {
  mail.seed();
  await page.goto("/app/settings?tab=mail");
  await settled(page);
  const panel = page.getByTestId("mail-panel");
  await expect(panel.getByTestId("mail-status")).toContainText(text("mail.lastNone"));
  await expect(panel.getByTestId("mail-queued")).toContainText("2");
  await expect(panel.getByTestId("mail-password-state")).toContainText(text("mail.passwordStored"));
  await expect(panel).toContainText(EMAIL);

  await panel.getByTestId("mail-test").click();
  await expect(panel.getByTestId("mail-test-sent")).toContainText(EMAIL);
  await expect(panel.getByTestId("mail-last")).toContainText("Sent");
  expect(mail.find("POST", /^mail\/test$/)).toHaveLength(1);
  expect(mail.find("POST", /^mail\/test$/)[0]?.body).toBeNull();

  mail.failure = "auth_failed";
  await panel.getByTestId("mail-test").click();
  const failure = panel.getByTestId("mail-test-error");
  await expect(failure).toContainText(text("error.MAIL_SEND_FAILED"));
  await expect(failure).toContainText(text("mail.failure.auth_failed"));
  await expect(failure).not.toContainText("auth_failed");
  await expect(panel.getByTestId("mail-test-sent")).toHaveCount(0);
  await expect(panel.getByTestId("mail-last")).toContainText(text("mail.failure.auth_failed"));
  await expectAccessible(page);
});

test("removing the server asks first and mails are stored only again", async ({ page, mail }) => {
  mail.seed();
  await page.goto("/app/settings?tab=mail");
  await settled(page);
  const panel = page.getByTestId("mail-panel");
  await panel.getByTestId("mail-remove").click();
  const dialog = page.getByTestId("mail-remove-dialog");
  await expect(dialog).toContainText(text("mail.removeLead"));
  await dialog.getByTestId("mail-remove-cancel").click();
  expect(mail.find("DELETE", /^mail$/)).toHaveLength(0);
  await panel.getByTestId("mail-remove").click();
  await dialog.getByTestId("mail-remove-confirm").click();
  await expect(page.getByTestId("toast")).toContainText(text("mail.removed"));
  expect(mail.find("DELETE", /^mail$/)).toHaveLength(1);
  await expect(panel.getByTestId("mail-status")).toContainText(text("mail.unconfiguredLead"));
  await expect(panel.getByTestId("mail-test")).toHaveCount(0);
  await expect(panel.getByTestId("mail-host")).toHaveValue("");
});

test("a member without the permission sees no mail tab and sends no mail request", async ({
  page,
  backend,
  mail,
}) => {
  backend.memberships = [{ organization_id: ORG, slug: "example", name: "Example Inc.", role: "read_only" }];
  await page.goto("/app/settings");
  await settled(page);
  await expect(page.getByTestId("tab-retention")).toBeVisible();
  await expect(page.getByTestId("tab-mail")).toHaveCount(0);
  await page.goto("/app/settings?tab=mail");
  await settled(page);
  await expect(page.getByTestId("tab-members")).toHaveAttribute("aria-selected", "true");
  await expect(page.getByTestId("mail-panel")).toHaveCount(0);
  expect(mail.calls).toEqual([]);
});

test("the mail tab reads its labels from the Turkish locale file", async ({
  page,
  context,
  baseURL,
  mail,
}) => {
  mail.seed();
  await context.addCookies([{ name: "waf_lang", value: "tr", url: baseURL ?? "" }]);
  await page.goto("/app/settings?tab=mail");
  await settled(page);
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await expect(page.getByTestId("tab-mail")).toHaveText(turkish["settings.tab.mail"] ?? "");
  await expect(page.getByTestId("mail-panel")).toContainText(turkish["mail.passwordStored"] ?? "");
});
