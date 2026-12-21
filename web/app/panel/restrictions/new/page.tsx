import { connection } from "next/server";
import { NewRestrictionPage } from "@/components/restrictions/create";

export default async function Page() {
  await connection();
  return <NewRestrictionPage />;
}
