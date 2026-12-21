import { cookies } from "next/headers";
import { ApiReference } from "@/components/site/api-reference";
import { SESSION_COOKIE } from "@/lib/prefs";

export default async function ApiReferencePage() {
  const jar = await cookies();
  return <ApiReference signedIn={jar.has(SESSION_COOKIE)} />;
}
