import { connection } from "next/server";
import { VerifyEmail } from "@/components/sign-up";

const TOKEN = /^[A-Za-z0-9._-]{8,128}$/;

export default async function VerifyEmailPage({
  searchParams,
}: {
  searchParams: Promise<{ token?: string | string[] }>;
}) {
  await connection();
  const { token } = await searchParams;
  return <VerifyEmail token={typeof token === "string" && TOKEN.test(token) ? token : ""} />;
}
