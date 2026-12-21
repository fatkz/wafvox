import { connection } from "next/server";
import { PlatformHealth } from "@/components/platform";

export default async function PlatformHealthPage() {
  await connection();
  return <PlatformHealth />;
}
