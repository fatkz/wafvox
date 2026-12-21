import { connection } from "next/server";
import { EditConnectorPage } from "@/components/connectors/pages";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  await connection();
  const { id } = await params;
  return <EditConnectorPage id={id} />;
}
