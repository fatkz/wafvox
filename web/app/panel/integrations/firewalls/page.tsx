import { connection } from "next/server";
import { ConnectorList } from "@/components/connectors/list";

export default async function Page() {
  await connection();
  return <ConnectorList />;
}
