import { connection } from "next/server";
import { PlatformOrganization } from "@/components/platform";

export default async function PlatformOrganizationPage({ params }: { params: Promise<{ org: string }> }) {
  await connection();
  const { org } = await params;
  return <PlatformOrganization org={org} />;
}
