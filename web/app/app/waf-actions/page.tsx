import { connection } from "next/server";
import { WafActions } from "@/components/workspace/waf-actions";

export default async function WafActionsPage() {
  await connection();
  return <WafActions />;
}
