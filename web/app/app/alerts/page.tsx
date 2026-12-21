import { connection } from "next/server";
import { Alerts } from "@/components/workspace/alerts";

export default async function AlertsPage() {
  await connection();
  return <Alerts />;
}
