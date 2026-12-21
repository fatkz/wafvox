import { connection } from "next/server";
import { Sessions } from "@/components/workspace/sessions";

export default async function SessionsPage() {
  await connection();
  return <Sessions />;
}
