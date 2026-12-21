"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { useApp } from "@/components/app";
import { LoadingState } from "@/components/kit";

export function WorkspaceHome() {
  const { t } = useApp();
  const router = useRouter();
  useEffect(() => {
    router.replace("/app/overview");
  }, [router]);
  return (
    <>
      <h1 className="sr-only" data-testid="page-title">
        {t("shell.workspace")}
      </h1>
      <LoadingState />
    </>
  );
}
