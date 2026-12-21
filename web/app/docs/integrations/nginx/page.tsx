import { cookies } from "next/headers";
import { NginxDoc } from "@/components/site/docs";
import { SESSION_COOKIE } from "@/lib/prefs";

export default async function NginxDocPage() {
  const jar = await cookies();
  return <NginxDoc signedIn={jar.has(SESSION_COOKIE)} />;
}
