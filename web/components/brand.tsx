"use client";

import { useApp } from "@/components/app";
import { cx } from "@/components/ui";

export function Mark(props: { size?: number }) {
  const size = props.size ?? 28;
  return (
    <svg
      viewBox="0 0 64 64"
      width={size}
      height={size}
      aria-hidden="true"
      focusable="false"
      className="shrink-0"
    >
      <path
        d="M32 4.5 54.5 12.5V30c0 13.6-9.3 23.6-22.5 29.2C18.8 53.6 9.5 43.6 9.5 30V12.5Z"
        fill="#0B1015"
        stroke="#26343E"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="M19 21.5 25.6 39.5 32 26"
        fill="none"
        stroke="#EAF2F5"
        strokeWidth="4.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M32 26 38.4 39.5 45 21.5"
        fill="none"
        stroke="#60E6BD"
        strokeWidth="4.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function Brand() {
  const { product } = useApp();
  return (
    <span className="flex min-w-0 items-center gap-2.5">
      <Mark size={28} />
      <span
        className="truncate text-[0.9375rem] leading-none font-semibold tracking-[-0.01em] text-fg"
        data-testid="product-name"
      >
        {product}
      </span>
    </span>
  );
}

export function Wordmark(props: { compact?: boolean; className?: string }) {
  const { product } = useApp();
  return (
    <span className={cx("flex min-w-0 items-center gap-2.5", props.className)}>
      <Mark />
      <span
        className={cx(
          "truncate text-[1.0625rem] leading-none font-semibold tracking-[-0.02em] text-fg",
          props.compact && "sr-only",
        )}
        data-testid="wordmark"
      >
        {product}
      </span>
    </span>
  );
}
