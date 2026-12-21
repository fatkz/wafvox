"use client";

import { useApp } from "@/components/app";
import { Notice } from "@/components/ui";

export function StreamNote({ stream }: { stream: string | undefined }) {
  const { t } = useApp();
  if (!stream) return null;
  return <Notice tone="info">{t("endpoints.streamNote", { kind: stream })}</Notice>;
}
