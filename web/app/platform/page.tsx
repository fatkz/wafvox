import { connection } from "next/server";
import { PlatformOrganizations } from "@/components/platform";

export default async function PlatformPage() {
  await connection();
  return <PlatformOrganizations />;
}
