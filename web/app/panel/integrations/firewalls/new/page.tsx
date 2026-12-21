import { connection } from "next/server";
import { NewConnectorPage } from "@/components/connectors/pages";

export default async function Page() {
  await connection();
  return <NewConnectorPage />;
}
