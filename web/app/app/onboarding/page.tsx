import { connection } from "next/server";
import { Onboarding } from "@/components/workspace/onboarding";

export default async function OnboardingPage() {
  await connection();
  return <Onboarding />;
}
