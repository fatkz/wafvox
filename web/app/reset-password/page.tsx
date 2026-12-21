import { connection } from "next/server";
import { ResetPassword } from "@/components/account";
import { tokenShape } from "@/lib/views/account";

export default async function ResetPasswordPage({
  searchParams,
}: {
  searchParams: Promise<{ token?: string | string[] }>;
}) {
  await connection();
  const { token } = await searchParams;
  return <ResetPassword token={tokenShape(token)} />;
}
