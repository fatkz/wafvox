import { connection } from "next/server";
import { Endpoints } from "@/components/workspace/endpoints";

export default async function EndpointsPage() {
  await connection();
  return <Endpoints />;
}
