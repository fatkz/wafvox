import { connection } from "next/server";
import { Usage } from "@/components/workspace/usage";

export default async function UsagePage() {
  await connection();
  return <Usage />;
}
