import { connection } from "next/server";
import { AiReview } from "@/components/workspace/ai";

export default async function AiReviewPage() {
  await connection();
  return <AiReview />;
}
