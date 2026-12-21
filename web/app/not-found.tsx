import { connection } from "next/server";
import { NotFoundView } from "@/components/fallback";

export default async function NotFound() {
  await connection();
  return <NotFoundView />;
}
