import type { MailSecurity, MailSettings, MailSettingsUpdate } from "../api/types.ts";

export const MAIL_PORTS = [25, 465, 587, 2525] as const;
export const MAIL_SECURITY = ["starttls", "tls", "none"] as const satisfies readonly MailSecurity[];
export const MAIL_FIELDS = [
  "host",
  "port",
  "security",
  "username",
  "password",
  "from_address",
  "from_name",
] as const;
export type MailField = (typeof MAIL_FIELDS)[number];
export type MailProblem = "required" | "invalid";
export type PasswordMode = "keep" | "set" | "remove";

export interface MailForm {
  host: string;
  port: string;
  security: string;
  username: string;
  password: string;
  passwordMode: PasswordMode;
  from_address: string;
  from_name: string;
}

export interface MailChange {
  body: MailSettingsUpdate | null;
  problems: Partial<Record<MailField, MailProblem>>;
  changed: boolean;
  setsPassword: boolean;
}

export interface MailStatus {
  state: "unconfigured" | "idle" | "sent" | "failed";
  at: string;
  code: string;
  queued: number;
}

const LABEL = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
const HOST_NAME = new RegExp(`^${LABEL}(?:\\.${LABEL})*$`);
const HOST_IPV6 = /^[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}$/;
const ADDRESS = new RegExp(`^[^\\s@"<>(),;:\\\\[\\]]{1,64}@${LABEL}(?:\\.${LABEL})+$`);

function controlled(value: string): boolean {
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function validHost(host: string): boolean {
  if (host.length > 253) {
    return false;
  }
  return host.includes(":") ? HOST_IPV6.test(host) : HOST_NAME.test(host);
}

function isSecurity(value: string): value is MailSecurity {
  return (MAIL_SECURITY as readonly string[]).includes(value);
}

export function mailForm(current: MailSettings): MailForm {
  if (!current.configured) {
    return {
      host: "",
      port: "587",
      security: "starttls",
      username: "",
      password: "",
      passwordMode: "set",
      from_address: "",
      from_name: "",
    };
  }
  return {
    host: current.host,
    port: String(current.port),
    security: current.security,
    username: current.username,
    password: "",
    passwordMode: current.password_set ? "keep" : "set",
    from_address: current.from_address,
    from_name: current.from_name,
  };
}

export function mailChange(current: MailSettings, form: MailForm): MailChange {
  const problems: Partial<Record<MailField, MailProblem>> = {};
  const host = form.host.trim();
  const portText = form.port.trim();
  const username = form.username.trim();
  const fromAddress = form.from_address.trim();
  const fromName = form.from_name.trim();
  if (host === "") {
    problems.host = "required";
  } else if (!validHost(host)) {
    problems.host = "invalid";
  }
  const port = /^[0-9]{1,5}$/.test(portText) ? Number(portText) : Number.NaN;
  if (portText === "") {
    problems.port = "required";
  } else if (!(MAIL_PORTS as readonly number[]).includes(port)) {
    problems.port = "invalid";
  }
  if (!isSecurity(form.security)) {
    problems.security = "invalid";
  }
  if (username.length > 254 || controlled(username)) {
    problems.username = "invalid";
  }
  if (fromAddress === "") {
    problems.from_address = "required";
  } else if (fromAddress.length > 254 || !ADDRESS.test(fromAddress)) {
    problems.from_address = "invalid";
  }
  if (fromName.length > 100 || controlled(fromName)) {
    problems.from_name = "invalid";
  }
  let password: string | undefined;
  if (form.passwordMode === "remove" && current.password_set) {
    password = "";
  } else if (form.passwordMode === "set" && form.password !== "") {
    if (form.password.length > 512 || controlled(form.password)) {
      problems.password = "invalid";
    }
    password = form.password;
  }
  const setsPassword = password !== undefined && password !== "";
  const changed =
    !current.configured ||
    password !== undefined ||
    host !== current.host ||
    port !== current.port ||
    form.security !== current.security ||
    username !== current.username ||
    fromAddress !== current.from_address ||
    fromName !== current.from_name;
  if (Object.keys(problems).length > 0 || !isSecurity(form.security)) {
    return { body: null, problems, changed, setsPassword };
  }
  const body: MailSettingsUpdate = {
    host,
    port,
    security: form.security,
    username,
    from_address: fromAddress,
    from_name: fromName,
    revision: current.revision,
  };
  if (password !== undefined) {
    body.password = password;
  }
  return { body, problems, changed, setsPassword };
}

export function mailStatus(current: MailSettings): MailStatus {
  if (!current.configured) {
    return { state: "unconfigured", at: "", code: "", queued: current.queued };
  }
  if (current.last === null) {
    return { state: "idle", at: "", code: "", queued: current.queued };
  }
  return { state: current.last.state, at: current.last.at, code: current.last.code, queued: current.queued };
}
