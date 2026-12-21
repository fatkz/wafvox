import { connection } from "next/server";
import { Team } from "@/components/workspace/team";

export default async function TeamPage() {
  await connection();
  return <Team />;
}
