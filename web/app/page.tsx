import { cookies } from "next/headers";
import { Home } from "@/components/site/home";
import { SESSION_COOKIE } from "@/lib/prefs";

export default async function HomePage() {
  const jar = await cookies();
  return <Home signedIn={jar.has(SESSION_COOKIE)} />;
}
