import type { ReactNode } from "react";
import { cookies } from "next/headers";
import { WorkspaceShell } from "@/components/workspace/shell";
import { NAV_COOKIE, parseCollapsed } from "@/lib/prefs";

export default async function WorkspaceLayout({ children }: { children: ReactNode }) {
  const jar = await cookies();
  return <WorkspaceShell collapsed={parseCollapsed(jar.get(NAV_COOKIE)?.value)}>{children}</WorkspaceShell>;
}
