import { connection } from "next/server";
import { RestrictionList } from "@/components/restrictions/list";

export default async function Page() {
  await connection();
  return <RestrictionList />;
}
