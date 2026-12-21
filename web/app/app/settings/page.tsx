import { connection } from "next/server";
import { Settings } from "@/components/workspace/settings";

export default async function SettingsPage() {
  await connection();
  return <Settings />;
}
