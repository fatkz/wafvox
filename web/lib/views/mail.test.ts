import assert from "node:assert/strict";
import { test } from "node:test";
import type { MailSettings } from "../api/types.ts";
import { MAIL_PORTS, MAIL_SECURITY, mailChange, mailForm, mailStatus } from "./mail.ts";
import type { MailForm } from "./mail.ts";

const empty: MailSettings = {
  configured: false,
  host: "",
  port: 0,
  security: "",
  username: "",
  password_set: false,
  from_address: "",
  from_name: "",
  revision: 0,
  updated_at: null,
  updated_by: null,
  last: null,
  queued: 0,
};

const stored: MailSettings = {
  configured: true,
  host: "smtp.example.com",
  port: 587,
  security: "starttls",
  username: "relay",
  password_set: true,
  from_address: "waf@example.com",
  from_name: "WAF",
  revision: 4,
  updated_at: "2026-12-20T10:00:00Z",
  updated_by: "u1",
  last: null,
  queued: 0,
};

const filled = (over: Partial<MailForm> = {}): MailForm => ({
  ...mailForm(empty),
  host: " smtp.example.com ",
  username: " relay ",
  from_address: " waf@example.com ",
  from_name: " Example WAF ",
  ...over,
});

test("the allowed ports and security values follow the contract", () => {
  assert.deepEqual([...MAIL_PORTS], [25, 465, 587, 2525]);
  assert.deepEqual([...MAIL_SECURITY], ["starttls", "tls", "none"]);
});

test("a new server starts on port 587 with STARTTLS and a password field", () => {
  const form = mailForm(empty);
  assert.equal(form.port, "587");
  assert.equal(form.security, "starttls");
  assert.equal(form.passwordMode, "set");
  assert.equal(form.password, "");
});

test("a stored server fills the form and keeps the password", () => {
  const form = mailForm(stored);
  assert.equal(form.host, "smtp.example.com");
  assert.equal(form.port, "587");
  assert.equal(form.security, "starttls");
  assert.equal(form.username, "relay");
  assert.equal(form.from_address, "waf@example.com");
  assert.equal(form.from_name, "WAF");
  assert.equal(form.passwordMode, "keep");
});

test("a valid form sends trimmed values, the numeric port and the revision, without a password", () => {
  const change = mailChange(empty, filled({ port: "465", security: "tls" }));
  assert.deepEqual(change.problems, {});
  assert.deepEqual(change.body, {
    host: "smtp.example.com",
    port: 465,
    security: "tls",
    username: "relay",
    from_address: "waf@example.com",
    from_name: "Example WAF",
    revision: 0,
  });
  assert.equal(change.setsPassword, false);
  assert.equal(change.changed, true);
});

test("an entered password is sent exactly as typed", () => {
  const change = mailChange(empty, filled({ password: " s3cret pass " }));
  assert.equal(change.body?.password, " s3cret pass ");
  assert.equal(change.setsPassword, true);
});

test("a stored password is kept, replaced or removed", () => {
  const keep = mailChange(stored, mailForm(stored));
  assert.ok(keep.body);
  assert.equal("password" in keep.body, false);
  assert.equal(keep.changed, false);

  const emptyReplace = mailChange(stored, { ...mailForm(stored), passwordMode: "set", password: "" });
  assert.ok(emptyReplace.body);
  assert.equal("password" in emptyReplace.body, false);
  assert.equal(emptyReplace.changed, false);

  const replace = mailChange(stored, { ...mailForm(stored), passwordMode: "set", password: "new-one" });
  assert.equal(replace.body?.password, "new-one");
  assert.equal(replace.setsPassword, true);
  assert.equal(replace.changed, true);

  const remove = mailChange(stored, { ...mailForm(stored), passwordMode: "remove", password: "ignored" });
  assert.equal(remove.body?.password, "");
  assert.equal(remove.setsPassword, false);
  assert.equal(remove.changed, true);
  assert.equal(remove.body?.revision, 4);
});

test("a change to any field marks the form as changed", () => {
  assert.equal(mailChange(stored, { ...mailForm(stored), from_name: "Security" }).changed, true);
  assert.equal(mailChange(stored, { ...mailForm(stored), port: "2525" }).changed, true);
  assert.equal(mailChange(stored, { ...mailForm(stored), host: " smtp.example.com " }).changed, false);
});

test("values outside the contract are refused before sending", () => {
  const cases: [Partial<MailForm>, Record<string, string>][] = [
    [{ host: "" }, { host: "required" }],
    [{ host: "bad host" }, { host: "invalid" }],
    [{ host: "-relay.example.com" }, { host: "invalid" }],
    [{ port: "" }, { port: "required" }],
    [{ port: "8025" }, { port: "invalid" }],
    [{ port: "587.0" }, { port: "invalid" }],
    [{ security: "ssl" }, { security: "invalid" }],
    [{ from_address: "" }, { from_address: "required" }],
    [{ from_address: "nobody" }, { from_address: "invalid" }],
    [{ from_address: "waf@localhost" }, { from_address: "invalid" }],
    [{ from_name: "WAF\r\nBcc: x@example.com" }, { from_name: "invalid" }],
    [{ from_name: "x".repeat(101) }, { from_name: "invalid" }],
    [{ username: "a\u0000b" }, { username: "invalid" }],
    [{ username: "u".repeat(255) }, { username: "invalid" }],
    [{ password: "p".repeat(513) }, { password: "invalid" }],
    [{ password: "line\nbreak" }, { password: "invalid" }],
  ];
  for (const [over, problems] of cases) {
    const change = mailChange(empty, filled(over));
    assert.deepEqual(change.problems, problems, JSON.stringify(over));
    assert.equal(change.body, null, JSON.stringify(over));
  }
});

test("addresses written as IP literals and every allowed port pass the check", () => {
  for (const host of ["10.0.0.25", "fd00::25", "mail-relay.internal"]) {
    assert.deepEqual(mailChange(empty, filled({ host })).problems, {}, host);
  }
  for (const port of MAIL_PORTS) {
    assert.equal(mailChange(empty, filled({ port: String(port) })).body?.port, port);
  }
  assert.equal(mailChange(empty, filled({ security: "none" })).body?.security, "none");
});

test("a password that is not sent is not checked", () => {
  const change = mailChange(stored, { ...mailForm(stored), passwordMode: "keep", password: "x\n" });
  assert.deepEqual(change.problems, {});
});

test("the status line reads the configuration and the last delivery", () => {
  assert.deepEqual(mailStatus(empty), { state: "unconfigured", at: "", code: "", queued: 0 });
  assert.deepEqual(mailStatus({ ...stored, queued: 3 }), { state: "idle", at: "", code: "", queued: 3 });
  assert.deepEqual(mailStatus({ ...stored, last: { state: "sent", at: "2026-12-21T08:00:00Z", code: "" } }), {
    state: "sent",
    at: "2026-12-21T08:00:00Z",
    code: "",
    queued: 0,
  });
  assert.deepEqual(
    mailStatus({
      ...stored,
      queued: 2,
      last: { state: "failed", at: "2026-12-21T08:05:00Z", code: "auth_failed" },
    }),
    { state: "failed", at: "2026-12-21T08:05:00Z", code: "auth_failed", queued: 2 },
  );
});
