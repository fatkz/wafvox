"use client";

import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { useApp } from "@/components/app";
import { Icon } from "@/components/kit";
import type { IconName } from "@/components/kit";
import { cx } from "@/components/ui";

type ToastTone = "ok" | "bad" | "info";

interface Toast {
  id: number;
  tone: ToastTone;
  text: string;
}

const LIFETIME = 6_000;
const TONES: Record<ToastTone, { className: string; icon: IconName }> = {
  ok: { className: "text-ok-fg", icon: "check" },
  bad: { className: "text-bad-fg", icon: "alert" },
  info: { className: "text-info-fg", icon: "info" },
};

const ToastContext = createContext<((tone: ToastTone, text: string) => void) | null>(null);

export function ToastProvider(props: { children: ReactNode }) {
  const { t } = useApp();
  const [items, setItems] = useState<Toast[]>([]);
  const sequence = useRef(0);
  const dismiss = useCallback((id: number) => setItems((list) => list.filter((item) => item.id !== id)), []);
  const push = useCallback(
    (tone: ToastTone, text: string) => {
      sequence.current += 1;
      const id = sequence.current;
      setItems((list) => [...list.slice(-2), { id, tone, text }]);
      window.setTimeout(() => dismiss(id), LIFETIME);
    },
    [dismiss],
  );
  const value = useMemo(() => push, [push]);
  return (
    <ToastContext.Provider value={value}>
      {props.children}
      <div
        role="status"
        aria-live="polite"
        className="pointer-events-none fixed right-4 bottom-4 left-4 z-30 flex flex-col items-end gap-2"
        data-testid="toasts"
      >
        {items.map((item) => (
          <div
            key={item.id}
            className="fade-in pointer-events-auto flex max-w-sm items-start gap-2.5 rounded-lg border border-line bg-surface py-2.5 pr-2 pl-3 text-sm text-fg shadow-xl"
            data-testid="toast"
          >
            <Icon name={TONES[item.tone].icon} className={cx("mt-0.5", TONES[item.tone].className)} />
            <span className="min-w-0 flex-1 break-words">{item.text}</span>
            <button
              type="button"
              aria-label={t("common.close")}
              onClick={() => dismiss(item.id)}
              className="-my-1 inline-flex size-7 shrink-0 items-center justify-center rounded-md text-muted hover:bg-raised hover:text-fg"
            >
              <Icon name="close" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): (tone: ToastTone, text: string) => void {
  const value = useContext(ToastContext);
  if (value === null) {
    throw new Error("ToastProvider missing");
  }
  return value;
}
