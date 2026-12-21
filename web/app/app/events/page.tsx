import { connection } from "next/server";
import { Events } from "@/components/workspace/events";

export default async function EventsPage() {
  await connection();
  return <Events />;
}
