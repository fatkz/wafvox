import { connection } from "next/server";
import { Setup } from "@/components/setup";
import { tokenShape } from "@/lib/views/account";

export default async function SetupPage({
  searchParams,
}: {
  searchParams: Promise<{ token?: string | string[] }>;
}) {
  await connection();
  const { token } = await searchParams;
  return <Setup token={tokenShape(token)} />;
}
