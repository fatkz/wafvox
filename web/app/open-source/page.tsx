import { cookies } from "next/headers";
import { OpenSource } from "@/components/site/docs";
import { SESSION_COOKIE } from "@/lib/prefs";

export default async function OpenSourcePage() {
  const jar = await cookies();
  return <OpenSource signedIn={jar.has(SESSION_COOKIE)} />;
}
