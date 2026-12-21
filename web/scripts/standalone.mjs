import { cpSync, existsSync, rmSync } from "node:fs";
import { join } from "node:path";

const target = join(".next", "standalone");
if (!existsSync(join(target, "server.js"))) {
  process.stderr.write("standalone build not found, run next build first\n");
  process.exit(1);
}
for (const [from, to] of [
  ["public", join(target, "public")],
  [join(".next", "static"), join(target, ".next", "static")],
]) {
  rmSync(to, { recursive: true, force: true });
  cpSync(from, to, { recursive: true });
}
