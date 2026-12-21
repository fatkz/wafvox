import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const seen = new Map();

function licenseOf(pkg) {
  if (typeof pkg.license === "string") return pkg.license;
  if (pkg.license && typeof pkg.license.type === "string") return pkg.license.type;
  if (Array.isArray(pkg.licenses)) return pkg.licenses.map((item) => item.type).join(" OR ");
  return "UNKNOWN";
}

function visit(dir) {
  let names;
  try {
    names = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of names) {
    if (name.startsWith(".")) continue;
    const full = join(dir, name);
    if (name.startsWith("@")) {
      visit(full);
      continue;
    }
    let stat;
    try {
      stat = statSync(full);
    } catch {
      continue;
    }
    if (!stat.isDirectory()) continue;
    try {
      const pkg = JSON.parse(readFileSync(join(full, "package.json"), "utf8"));
      if (pkg.name && pkg.version) {
        seen.set(pkg.name + "@" + pkg.version, {
          name: pkg.name,
          version: pkg.version,
          license: licenseOf(pkg),
        });
      }
    } catch {
      continue;
    }
    visit(join(full, "node_modules"));
  }
}

visit("node_modules");
process.stdout.write(JSON.stringify([...seen.values()].sort((a, b) => a.name.localeCompare(b.name))));
