import { connection } from "next/server";
import { ConnectorDetailPage } from "@/components/connectors/pages";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  await connection();
  const { id } = await params;
  return <ConnectorDetailPage id={id} />;
}
