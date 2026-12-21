import { connection } from "next/server";
import { Recommendations } from "@/components/workspace/recommendations";

export default async function RecommendationsPage() {
  await connection();
  return <Recommendations />;
}
