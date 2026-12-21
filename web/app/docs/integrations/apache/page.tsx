import { cookies } from "next/headers";
import { ApacheDoc } from "@/components/site/docs";
import { SESSION_COOKIE } from "@/lib/prefs";

export default async function ApacheDocPage() {
  const jar = await cookies();
  return <ApacheDoc signedIn={jar.has(SESSION_COOKIE)} />;
}
