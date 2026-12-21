import { connection } from "next/server";
import { Analytics } from "@/components/workspace/analytics";

export default async function AnalyticsPage() {
  await connection();
  return <Analytics />;
}
