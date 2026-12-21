import { connection } from "next/server";
import { AcceptInvitation } from "@/components/account";
import { tokenShape } from "@/lib/views/account";

export default async function AcceptInvitationPage({
  searchParams,
}: {
  searchParams: Promise<{ token?: string | string[] }>;
}) {
  await connection();
  const { token } = await searchParams;
  return <AcceptInvitation token={tokenShape(token)} />;
}
