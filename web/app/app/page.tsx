import { connection } from "next/server";
import { WorkspaceHome } from "@/components/workspace/home";

export default async function WorkspaceIndexPage() {
  await connection();
  return <WorkspaceHome />;
}
