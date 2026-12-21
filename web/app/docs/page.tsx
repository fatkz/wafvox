import { cookies } from "next/headers";
import { DocsHome } from "@/components/site/docs";
import { SESSION_COOKIE } from "@/lib/prefs";

export default async function DocsHomePage() {
  const jar = await cookies();
  return <DocsHome signedIn={jar.has(SESSION_COOKIE)} />;
}
