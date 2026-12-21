import { connection } from "next/server";
import { SignUp } from "@/components/sign-up";

export default async function SignUpPage() {
  await connection();
  return <SignUp />;
}
