import { connection } from "next/server";
import { SignIn } from "@/components/sign-in";
import { safeNext } from "@/lib/prefs";

export default async function SignInPage({
  searchParams,
}: {
  searchParams: Promise<{ next?: string | string[] }>;
}) {
  await connection();
  const { next } = await searchParams;
  return <SignIn next={safeNext(typeof next === "string" ? next : null)} />;
}
