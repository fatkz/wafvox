"use client";

import { ErrorView } from "@/components/fallback";

export default function ErrorPage({ reset }: { error: Error; reset: () => void }) {
  return <ErrorView reset={reset} />;
}
