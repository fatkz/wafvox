import { connection } from "next/server";
import { ProtectionTest } from "@/components/workspace/protection-test";

export default async function ProtectionTestPage() {
  await connection();
  return <ProtectionTest />;
}
