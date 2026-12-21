import { connection } from "next/server";
import { Overview } from "@/components/workspace/overview";

export default async function OverviewPage() {
  await connection();
  return <Overview />;
}
