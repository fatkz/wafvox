import { connection } from "next/server";
import { Integrations } from "@/components/workspace/integrations";

export default async function IntegrationsPage() {
  await connection();
  return <Integrations />;
}
