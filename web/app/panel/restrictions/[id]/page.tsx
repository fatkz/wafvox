import { connection } from "next/server";
import { RestrictionDetailPage } from "@/components/restrictions/detail";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  await connection();
  const { id } = await params;
  return <RestrictionDetailPage id={id} />;
}
