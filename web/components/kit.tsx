"use client";

import Link from "next/link";
import { useId, useMemo, useRef, useState } from "react";
import type { KeyboardEvent, ReactNode, RefObject } from "react";
import { useApp } from "@/components/app";
import { modalEvents, useModal, useOutsidePress } from "@/components/hooks";
import { Badge, Button, ErrorNotice, FieldRow, TextField, cx } from "@/components/ui";
import type { Tone } from "@/components/ui";
import { isApiError } from "@/lib/api/client";
import type { Key } from "@/lib/i18n/index";
import { RANGE_PRESETS, fromLocalInput, toLocalInput } from "@/lib/range";
import type { RangeValue } from "@/lib/range";
import { rowAt } from "@/lib/views/outside";
import type { Box, Point } from "@/lib/views/outside";

const ICONS = {
  menu: "M2.5 4.5h11M2.5 8h11M2.5 11.5h11",
  close: "M4 4l8 8M12 4l-8 8",
  search: "M7 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM10.6 10.6 14 14",
  left: "M9.5 3.5 5 8l4.5 4.5",
  right: "M6.5 3.5 11 8l-4.5 4.5",
  down: "M3.5 6 8 10.5 12.5 6",
  check: "M3 8.5 6.5 12 13 4.5",
  alert: "M8 2.5 14 13H2L8 2.5zM8 6.5v3M8 11.2v.3",
  block: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM3.8 3.8l8.4 8.4",
  eye: "M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8zM8 9.8a1.8 1.8 0 1 0 0-3.6 1.8 1.8 0 0 0 0 3.6z",
  pause: "M5.5 3.5v9M10.5 3.5v9",
  play: "M5 3.5v9l7.5-4.5L5 3.5z",
  refresh: "M13 8a5 5 0 1 1-1.6-3.7M13 2.5v2.8h-2.8",
  sun: "M8 10.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1",
  moon: "M13 9.5A5.5 5.5 0 0 1 6.5 3 5.5 5.5 0 1 0 13 9.5z",
  monitor: "M2.5 3.5h11v7h-11zM6 13.5h4M8 10.5v3",
  dot: "M8 9.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z",
  external: "M6.5 3.5h-3v9h9v-3M9 3.5h3.5V7M12.5 3.5 7.5 8.5",
  plus: "M8 3v10M3 8h10",
  collapse: "M2.5 3.5h11v9h-11zM6 3.5v9M10.5 6.5 9 8l1.5 1.5",
  grid: "M2.5 2.5H7V7H2.5zM9 2.5h4.5V7H9zM2.5 9H7v4.5H2.5zM9 9h4.5v4.5H9z",
  route:
    "M3.5 4.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3zM12.5 14.5a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3zM3.5 4.5v2a2 2 0 0 0 2 2h5a2 2 0 0 1 2 2v1",
  list: "M5.5 4h8M5.5 8h8M5.5 12h8M2.5 4h.01M2.5 8h.01M2.5 12h.01",
  clock: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM8 4.5V8l2.5 1.5",
  layers: "M8 2 2 5l6 3 6-3-6-3zM2 8l6 3 6-3M2 11l6 3 6-3",
  plug: "M6 2v3M10 2v3M4.5 5h7v3a3.5 3.5 0 0 1-7 0V5zM8 11.5V14",
  spark: "M8 2v4M8 10v4M2 8h4M10 8h4",
  bars: "M3 13V8M8 13V3M13 13V6",
  users:
    "M6 7.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM1.5 13.5a4.5 4.5 0 0 1 9 0M11 7.2a2.2 2.2 0 1 0 0-4.4M14.5 13.5a3.5 3.5 0 0 0-2.5-3.4",
  sliders:
    "M2.5 4.5h7M12.5 4.5h1M2.5 11.5h1M6.5 11.5h7M11 6a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3zM5 13a1.5 1.5 0 1 0 0-3 1.5 1.5 0 0 0 0 3z",
  wall: "M2.5 3.5h11v9h-11zM2.5 6.5h11M2.5 9.5h11M6 3.5v3M10 6.5v3M6 9.5v3",
  signout: "M6.5 2.5h-4v11h4M10 5l3 3-3 3M13 8H6",
  info: "M8 14A6 6 0 1 0 8 2a6 6 0 0 0 0 12zM8 7.3v3.7M8 5v.2",
  inbox: "M2.5 9h3l1 2h3l1-2h3M4.2 3.5h7.6l1.7 5.5v3.5h-11V9z",
  updown: "M5 6l3-3 3 3M5 10l3 3 3-3",
  building: "M3 13.5V3.5h6.5v10M9.5 6.5H13v7M2 13.5h12M5.2 6h2M5.2 8.5h2M5.2 11h2",
  calendar: "M2.5 4h11v9.5h-11zM2.5 7h11M5.5 2.5v3M10.5 2.5v3",
} as const;

export type IconName = keyof typeof ICONS;

export function Icon(props: { name: IconName; className?: string }) {
  return (
    <svg
      viewBox="0 0 16 16"
      width="16"
      height="16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      className={cx("shrink-0", props.className)}
    >
      <path d={ICONS[props.name]} />
    </svg>
  );
}

export type DecisionState = "allow" | "block" | "review" | "observe" | "neutral" | "info";

const STATES: Record<DecisionState, { tone: Tone; icon: IconName | null }> = {
  allow: { tone: "ok", icon: "check" },
  block: { tone: "bad", icon: "block" },
  review: { tone: "warn", icon: "alert" },
  observe: { tone: "info", icon: "eye" },
  neutral: { tone: "neutral", icon: null },
  info: { tone: "info", icon: null },
};

export function StateBadge(props: { state: DecisionState; children: ReactNode; testId?: string }) {
  const { tone, icon } = STATES[props.state];
  return (
    <Badge tone={tone} testId={props.testId} data={{ state: props.state }}>
      {icon ? <Icon name={icon} className="size-3" /> : null}
      {props.children}
    </Badge>
  );
}

export function IconButton(props: {
  icon: IconName;
  label: string;
  onClick: () => void;
  pressed?: boolean;
  expanded?: boolean;
  testId?: string;
  show?: "always" | "mobile" | "desktop";
  quiet?: boolean;
}) {
  const display =
    props.show === "mobile"
      ? "inline-flex lg:hidden"
      : props.show === "desktop"
        ? "hidden lg:inline-flex"
        : "inline-flex";
  return (
    <button
      type="button"
      aria-label={props.label}
      title={props.label}
      aria-pressed={props.pressed}
      aria-expanded={props.expanded}
      onClick={props.onClick}
      className={cx(
        display,
        "size-9 shrink-0 items-center justify-center rounded-md border transition-colors hover:bg-raised",
        props.quiet
          ? "border-transparent text-muted hover:text-fg"
          : "border-line bg-surface text-fg shadow-sm",
      )}
      data-testid={props.testId}
    >
      <Icon name={props.icon} />
    </button>
  );
}

export function Switch(props: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  disabled?: boolean;
  testId?: string;
  labelClassName?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={props.checked}
      disabled={props.disabled}
      onClick={() => props.onChange(!props.checked)}
      className="inline-flex min-h-9 max-w-full min-w-9 items-center gap-2 rounded-md text-left text-sm font-medium text-fg disabled:cursor-not-allowed disabled:opacity-55"
      data-testid={props.testId}
    >
      <span
        className={cx(
          "flex h-5 w-8.5 shrink-0 items-center rounded-full border px-0.5 transition-colors",
          props.checked ? "border-accent bg-accent" : "border-line-strong bg-raised",
        )}
      >
        <span
          className={cx(
            "size-3.5 rounded-full shadow-sm transition-transform",
            props.checked ? "translate-x-3.5 bg-accent-fg" : "translate-x-0 bg-line-strong",
          )}
        />
      </span>
      {props.labelClassName ? <span className={props.labelClassName}>{props.label}</span> : props.label}
    </button>
  );
}

export function Checkbox(props: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: ReactNode;
  disabled?: boolean;
  testId?: string;
}) {
  return (
    <label className="flex items-start gap-2.5 py-2 text-sm text-fg">
      <input
        type="checkbox"
        checked={props.checked}
        disabled={props.disabled}
        onChange={(event) => props.onChange(event.target.checked)}
        className="mt-0.5 size-4 shrink-0 accent-accent"
        data-testid={props.testId}
      />
      <span>{props.label}</span>
    </label>
  );
}

export function Tabs<T extends string>(props: {
  label: string;
  base: string;
  tabs: readonly { id: T; label: string }[];
  value: T;
  onChange: (next: T) => void;
}) {
  const refs = useRef<Record<string, HTMLButtonElement | null>>({});
  function move(event: KeyboardEvent, index: number) {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    const target =
      event.key === "Home"
        ? props.tabs[0]
        : event.key === "End"
          ? props.tabs.at(-1)
          : step === 0
            ? undefined
            : props.tabs[(index + step + props.tabs.length) % props.tabs.length];
    if (target) {
      event.preventDefault();
      props.onChange(target.id);
      refs.current[target.id]?.focus();
    }
  }
  return (
    <div
      role="tablist"
      aria-label={props.label}
      className="flex max-w-full flex-wrap gap-x-5 border-b border-line"
    >
      {props.tabs.map((tab, index) => {
        const active = tab.id === props.value;
        return (
          <button
            key={tab.id}
            ref={(node) => {
              refs.current[tab.id] = node;
            }}
            type="button"
            role="tab"
            id={`${props.base}-tab-${tab.id}`}
            aria-selected={active}
            aria-controls={`${props.base}-panel-${tab.id}`}
            tabIndex={active ? 0 : -1}
            onClick={() => props.onChange(tab.id)}
            onKeyDown={(event) => move(event, index)}
            className={cx(
              "-mb-px min-h-10 shrink-0 border-b-2 px-0.5 text-sm font-medium whitespace-nowrap transition-colors",
              active
                ? "border-accent text-fg"
                : "border-transparent text-muted hover:border-line-strong hover:text-fg",
            )}
            data-testid={`tab-${tab.id}`}
          >
            {tab.label}
          </button>
        );
      })}
    </div>
  );
}

export function TabPanel(props: { base: string; id: string; children: ReactNode }) {
  return (
    <div
      role="tabpanel"
      id={`${props.base}-panel-${props.id}`}
      aria-labelledby={`${props.base}-tab-${props.id}`}
      className="flex flex-col gap-4"
    >
      {props.children}
    </div>
  );
}

export interface Column<T> {
  id: string;
  header: string;
  cell: (row: T) => ReactNode;
  align?: "end";
  mono?: boolean;
}

export function DataTable<T>({
  regionRef,
  ...props
}: {
  label: string;
  columns: readonly Column<T>[];
  rows: readonly T[];
  rowKey: (row: T) => string;
  selected?: string;
  regionRef?: RefObject<HTMLDivElement | null>;
  testId?: string;
}) {
  return (
    <div
      ref={regionRef}
      role="region"
      aria-label={props.label}
      tabIndex={0}
      className="max-w-full overflow-x-auto rounded-xl border border-line bg-surface shadow-sm"
      data-testid={props.testId}
    >
      <table aria-label={props.label} className="w-full min-w-max border-collapse text-left text-[13px]">
        <thead>
          <tr>
            {props.columns.map((column) => (
              <th
                key={column.id}
                scope="col"
                className={cx(
                  "h-10 border-b border-line bg-surface px-3 text-xs font-medium whitespace-nowrap text-muted first:pl-4 last:pr-4",
                  column.align === "end" && "text-right",
                )}
              >
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {props.rows.map((row) => {
            const key = props.rowKey(row);
            return (
              <tr
                key={key}
                data-row={key}
                aria-selected={props.selected === undefined ? undefined : props.selected === key}
                className={cx(
                  "border-b border-line transition-colors last:border-b-0",
                  props.selected === key ? "bg-accent-soft" : "hover:bg-raised",
                )}
              >
                {props.columns.map((column) => (
                  <td
                    key={column.id}
                    className={cx(
                      "h-11 px-3 py-2 align-middle text-fg first:pl-4 last:pr-4",
                      column.align === "end" && "tabular text-right",
                      column.mono && "font-mono text-xs",
                    )}
                  >
                    {column.cell(row)}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function tableRowAt(region: HTMLElement | null, point: Point): string | null {
  if (region === null) {
    return null;
  }
  const rows = [...region.querySelectorAll<HTMLElement>("tr[data-row]")].map((row) => ({
    key: row.dataset.row ?? "",
    box: row.getBoundingClientRect(),
  }));
  const clips: Box[] = [];
  const covers: Box[] = [];
  for (let node: HTMLElement | null = region; node !== null; node = node.parentElement) {
    const style = getComputedStyle(node);
    if (style.overflowX !== "visible" || style.overflowY !== "visible") {
      clips.push(node.getBoundingClientRect());
    }
    for (const sibling of node.parentElement?.children ?? []) {
      if (sibling !== node && ["sticky", "fixed"].includes(getComputedStyle(sibling).position)) {
        covers.push(sibling.getBoundingClientRect());
      }
    }
  }
  return rowAt(point, rows, clips, covers);
}

export function Pagination(props: {
  label: string;
  onPrevious?: () => void;
  onNext?: () => void;
  summary?: string;
}) {
  const { t } = useApp();
  return (
    <nav aria-label={props.label} className="flex flex-wrap items-center justify-between gap-3">
      <p className="tabular text-xs text-muted" data-testid="page-summary">
        {props.summary ?? ""}
      </p>
      <div className="flex gap-2">
        <Button disabled={!props.onPrevious} onClick={props.onPrevious} data-testid="page-previous">
          <Icon name="left" />
          {t("common.previous")}
        </Button>
        <Button disabled={!props.onNext} onClick={props.onNext} data-testid="page-next">
          {t("common.next")}
          <Icon name="right" />
        </Button>
      </div>
    </nav>
  );
}

export function Drawer(props: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  side?: "start" | "end";
  onOutside?: (point: Point) => void;
  testId?: string;
}) {
  const { t } = useApp();
  const titleId = useId();
  const { open, onOutside } = props;
  const ref = useModal(open);
  useOutsidePress(ref, open && onOutside !== undefined, (point) => onOutside?.(point));
  return (
    <dialog
      ref={ref}
      aria-labelledby={open ? titleId : undefined}
      {...modalEvents(props.onClose)}
      className={cx(
        props.side === "start" ? "drawer-start border-r" : "drawer border-l",
        "fade-in border-line bg-surface p-0 text-fg shadow-xl",
      )}
      data-testid={props.testId}
    >
      {open ? (
        <div className="flex h-full flex-col">
          <div className="flex min-h-14 items-start justify-between gap-3 border-b border-line px-4 py-2.5 sm:px-5">
            <h2 id={titleId} className="min-w-0 py-1.5 text-base leading-6 font-semibold break-words">
              {props.title}
            </h2>
            <IconButton
              icon="close"
              label={t("common.close")}
              onClick={props.onClose}
              quiet
              testId="drawer-close"
            />
          </div>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 py-4 sm:px-5 [&>*]:shrink-0">
            {props.children}
          </div>
        </div>
      ) : null}
    </dialog>
  );
}

export function Tooltip(props: {
  label: string;
  align?: "end";
  children: (describedBy: string) => ReactNode;
}) {
  const id = useId();
  return (
    <span className="group relative inline-flex">
      {props.children(id)}
      <span
        role="tooltip"
        id={id}
        className={cx(
          "pointer-events-none absolute top-full z-20 mt-1 hidden w-max max-w-56 rounded-md bg-fg px-2 py-1 text-xs text-bg shadow-md group-focus-within:block group-hover:block",
          props.align === "end" ? "right-0" : "left-1/2 -translate-x-1/2",
        )}
      >
        {props.label}
      </span>
    </span>
  );
}

export function Skeleton(props: { rows?: number }) {
  return (
    <div aria-hidden="true" className="flex flex-col gap-2">
      {Array.from({ length: props.rows ?? 4 }, (_, index) => (
        <div key={index} className={cx("pulse h-8 rounded-md bg-raised", index % 3 === 2 && "w-2/3")} />
      ))}
    </div>
  );
}

export function LoadingState(props: { label?: string; rows?: number }) {
  const { t } = useApp();
  return (
    <div role="status" data-testid="loading" className="flex flex-col gap-3">
      <p className="text-sm text-muted">{props.label ?? t("common.loading")}</p>
      <Skeleton rows={props.rows} />
    </div>
  );
}

function StatePanel(props: {
  icon: IconName;
  title: string;
  lead?: ReactNode;
  children?: ReactNode;
  live?: "status" | "alert";
  testId?: string;
}) {
  return (
    <div
      role={props.live}
      className="flex items-start gap-3.5 rounded-xl border border-line bg-surface px-4 py-5 shadow-sm sm:px-5 [.card_&]:border-0 [.card_&]:px-0 [.card_&]:py-2 [.card_&]:shadow-none"
      data-testid={props.testId}
    >
      <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-line bg-raised text-muted">
        <Icon name={props.icon} />
      </span>
      <div className="flex min-w-0 flex-1 flex-col items-start gap-3">
        <div className="flex flex-col gap-0.5">
          <p className="flex min-h-8 items-center text-sm leading-5 font-semibold text-fg">{props.title}</p>
          {props.lead ? <div className="max-w-2xl text-[13px] leading-5 text-muted">{props.lead}</div> : null}
        </div>
        {props.children}
      </div>
    </div>
  );
}

export function EmptyState(props: {
  title: string;
  lead?: ReactNode;
  action?: ReactNode;
  icon?: IconName;
  testId?: string;
}) {
  return (
    <StatePanel
      icon={props.icon ?? "inbox"}
      title={props.title}
      lead={props.lead}
      testId={props.testId ?? "empty"}
    >
      {props.action}
    </StatePanel>
  );
}

export function ForbiddenState() {
  const { t } = useApp();
  return (
    <StatePanel
      icon="block"
      title={t("state.forbiddenTitle")}
      lead={t("state.forbiddenLead")}
      live="alert"
      testId="forbidden"
    />
  );
}

export function OfflineState(props: { lastAt: string; onRetry: () => void }) {
  const { t, time } = useApp();
  return (
    <StatePanel
      icon="alert"
      title={t("state.offlineTitle")}
      lead={t("state.offlineLead", { at: time(props.lastAt) })}
      live="alert"
      testId="offline"
    >
      <Button onClick={props.onRetry} data-testid="offline-retry">
        <Icon name="refresh" />
        {t("common.retry")}
      </Button>
    </StatePanel>
  );
}

export function ErrorState(props: { error: unknown; onRetry?: () => void }) {
  const { t } = useApp();
  return (
    <ErrorNotice error={props.error} testId="load-error">
      {props.onRetry ? (
        <Button onClick={props.onRetry} data-testid="load-retry">
          <Icon name="refresh" />
          {t("common.retry")}
        </Button>
      ) : null}
    </ErrorNotice>
  );
}

export function isOffline(error: unknown): boolean {
  return (
    isApiError(error) &&
    (error.status === 0 || error.code === "CONTROL_UNAVAILABLE" || error.code === "PANEL_UNAVAILABLE")
  );
}

export function isForbidden(error: unknown): boolean {
  return isApiError(error) && error.status === 403 && error.code === "PERMISSION_DENIED";
}

export function ExternalLink(props: { href: string; children: ReactNode; testId?: string }) {
  const { t } = useApp();
  return (
    <a
      href={props.href}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex min-h-6 items-center gap-1 font-medium text-link underline underline-offset-2 hover:no-underline"
      data-testid={props.testId}
    >
      {props.children}
      <Icon name="external" className="size-3.5" />
      <span className="sr-only">{t("common.newTab")}</span>
    </a>
  );
}

export function Breadcrumb(props: { items: readonly { label: string; href?: string }[] }) {
  const { t } = useApp();
  return (
    <nav aria-label={t("shell.breadcrumb")}>
      <ol className="flex flex-wrap items-center gap-1.5 text-[13px] leading-5 text-muted">
        {props.items.map((item, index) => (
          <li key={`${item.label}-${index}`} className="flex items-center gap-1.5">
            {index > 0 ? <Icon name="right" className="size-3 text-line-strong" /> : null}
            {item.href ? (
              <Link
                href={item.href}
                prefetch={false}
                className="rounded-sm underline-offset-2 hover:underline"
              >
                {item.label}
              </Link>
            ) : (
              <span aria-current="page" className="font-medium text-fg">
                {item.label}
              </span>
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}

export interface Command {
  id: string;
  label: string;
  group: string;
  href: string;
}

export function CommandPalette(props: {
  open: boolean;
  onClose: () => void;
  commands: readonly Command[];
  onRun: (command: Command) => void;
}) {
  const { t } = useApp();
  const base = useId();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const { open } = props;
  const ref = useModal(open);
  const matches = useMemo(() => {
    const needle = query.trim().toLocaleLowerCase();
    return props.commands.filter(
      (command) =>
        needle === "" ||
        command.label.toLocaleLowerCase().includes(needle) ||
        command.group.toLocaleLowerCase().includes(needle),
    );
  }, [props.commands, query]);
  const current = Math.min(active, Math.max(0, matches.length - 1));
  function close() {
    setQuery("");
    setActive(0);
    props.onClose();
  }
  function key(event: KeyboardEvent) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const step = event.key === "ArrowDown" ? 1 : -1;
      setActive(matches.length === 0 ? 0 : (current + step + matches.length) % matches.length);
    }
    if (event.key === "Enter") {
      event.preventDefault();
      const command = matches[current];
      if (command) {
        props.onRun(command);
        close();
      }
    }
  }
  return (
    <dialog
      ref={ref}
      aria-label={t("command.title")}
      {...modalEvents(close)}
      className="palette fade-in overflow-hidden rounded-xl border border-line bg-surface p-0 text-fg shadow-xl"
      data-testid="command-palette"
    >
      {open ? (
        <div className="flex flex-col">
          <div className="flex items-center gap-2 border-b border-line px-3">
            <Icon name="search" className="text-muted" />
            <input
              role="combobox"
              aria-label={t("command.title")}
              aria-expanded="true"
              aria-controls={`${base}-list`}
              aria-activedescendant={matches[current] ? `${base}-${matches[current].id}` : undefined}
              autoFocus
              value={query}
              placeholder={t("command.placeholder")}
              onChange={(event) => {
                setQuery(event.target.value);
                setActive(0);
              }}
              onKeyDown={key}
              className="min-h-12 w-full bg-transparent text-sm text-fg outline-none placeholder:text-muted"
              data-testid="command-input"
            />
            <kbd className="rounded-sm border border-line bg-raised px-1.5 py-0.5 font-sans text-[11px] font-medium text-muted">
              Esc
            </kbd>
          </div>
          <ul
            role="listbox"
            id={`${base}-list`}
            aria-label={t("command.results")}
            className="max-h-80 overflow-y-auto p-1.5"
          >
            {matches.map((command, index) => (
              <li
                key={command.id}
                role="option"
                id={`${base}-${command.id}`}
                aria-selected={index === current}
                onMouseEnter={() => setActive(index)}
                onClick={() => {
                  props.onRun(command);
                  close();
                }}
                className={cx(
                  "flex min-h-9 cursor-pointer items-center justify-between gap-3 rounded-md px-2.5 text-sm",
                  index === current ? "bg-raised text-fg" : "text-fg",
                )}
                data-testid={`command-${command.id}`}
              >
                <span>{command.label}</span>
                <span className="text-xs text-muted">{command.group}</span>
              </li>
            ))}
          </ul>
          {matches.length === 0 ? (
            <p role="status" className="px-4 pb-4 text-sm text-muted">
              {t("command.empty")}
            </p>
          ) : null}
        </div>
      ) : null}
    </dialog>
  );
}

export function rangeLabel(
  range: RangeValue,
  t: (key: Key) => string,
  time: (iso: string) => string,
): string {
  return range.preset === "custom" ? `${time(range.from)} – ${time(range.to)}` : t(`range.${range.preset}`);
}

export function DateRangePicker(props: { value: RangeValue; onChange: (next: RangeValue) => void }) {
  const { t, time } = useApp();
  const titleId = useId();
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState<RangeValue>(props.value);
  const valid = draft.preset !== "custom" || (draft.from !== "" && draft.to !== "" && draft.from < draft.to);
  const ref = useModal(open);
  return (
    <>
      <button
        type="button"
        aria-haspopup="dialog"
        onClick={() => {
          setDraft(props.value);
          setOpen(true);
        }}
        className="inline-flex h-9 max-w-full min-w-0 items-center gap-2 rounded-md border border-line bg-surface px-2.5 text-sm text-fg shadow-sm transition-colors hover:bg-raised"
        data-testid="range-open"
      >
        <Icon name="calendar" className="text-muted" />
        <span className="sr-only">{t("range.label")}:</span>
        <span className="tabular truncate">{rangeLabel(props.value, t, time)}</span>
        <Icon name="down" className="size-3.5 text-muted" />
      </button>
      <dialog
        ref={ref}
        aria-labelledby={open ? titleId : undefined}
        {...modalEvents(() => setOpen(false))}
        className="m-auto w-[min(26rem,calc(100vw-2rem))] rounded-xl border border-line bg-surface p-0 text-fg shadow-xl"
        data-testid="range-dialog"
      >
        {open ? (
          <form
            className="flex flex-col gap-4 p-5"
            onSubmit={(event) => {
              event.preventDefault();
              if (valid) {
                props.onChange(draft);
                setOpen(false);
              }
            }}
          >
            <h2 id={titleId} className="text-base leading-6 font-semibold">
              {t("range.label")}
            </h2>
            <fieldset className="flex flex-col gap-1">
              <legend className="mb-1 text-sm font-medium text-fg">{t("range.presets")}</legend>
              {[...RANGE_PRESETS, "custom" as const].map((preset) => (
                <label key={preset} className="flex min-h-9 items-center gap-2.5 text-sm text-fg">
                  <input
                    type="radio"
                    name="range"
                    checked={draft.preset === preset}
                    onChange={() => setDraft({ ...draft, preset })}
                    className="size-4 accent-accent"
                    data-testid={`range-${preset}`}
                  />
                  {t(`range.${preset}`)}
                </label>
              ))}
            </fieldset>
            {draft.preset === "custom" ? (
              <div className="flex flex-col gap-3">
                <FieldRow className="sm:grid-cols-2">
                  <TextField
                    label={t("range.from")}
                    type="datetime-local"
                    value={toLocalInput(draft.from)}
                    onChange={(event) => setDraft({ ...draft, from: fromLocalInput(event.target.value) })}
                    testId="range-from"
                  />
                  <TextField
                    label={t("range.to")}
                    type="datetime-local"
                    value={toLocalInput(draft.to)}
                    onChange={(event) => setDraft({ ...draft, to: fromLocalInput(event.target.value) })}
                    testId="range-to"
                  />
                </FieldRow>
                <p className="text-xs text-muted">{t("range.zoneHint")}</p>
              </div>
            ) : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
              <Button type="submit" variant="primary" disabled={!valid} data-testid="range-apply">
                {t("common.apply")}
              </Button>
            </div>
          </form>
        ) : null}
      </dialog>
    </>
  );
}

export function Sparkline(props: { values: readonly number[]; label: string }) {
  const max = Math.max(1, ...props.values);
  const step = props.values.length > 1 ? 96 / (props.values.length - 1) : 0;
  const points = props.values
    .map((value, index) => `${(2 + index * step).toFixed(1)},${(22 - (value / max) * 20).toFixed(1)}`)
    .join(" ");
  return (
    <svg viewBox="0 0 100 24" role="img" aria-label={props.label} className="h-6 w-24 text-chart-neutral">
      <polyline points={points} fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  );
}

export type SeriesTone = "allow" | "block" | "review" | "observe" | "neutral";

const SERIES: Record<SeriesTone, { stroke: string; fill: string; dash?: string }> = {
  allow: { stroke: "stroke-chart-allow", fill: "fill-chart-allow" },
  block: { stroke: "stroke-chart-block", fill: "fill-chart-block", dash: "6 3" },
  review: { stroke: "stroke-chart-review", fill: "fill-chart-review", dash: "2 3" },
  observe: { stroke: "stroke-chart-observe", fill: "fill-chart-observe", dash: "8 3 2 3" },
  neutral: { stroke: "stroke-chart-neutral", fill: "fill-chart-neutral" },
};

export interface ChartSeries {
  id: string;
  label: string;
  tone: SeriesTone;
  values: readonly number[];
}

const CHART = { width: 720, height: 220, left: 48, right: 12, top: 12, bottom: 28 };

export function TimeSeries(props: {
  label: string;
  unit: string;
  source: string;
  note: string;
  times: readonly string[];
  series: readonly ChartSeries[];
  markers?: readonly { index: number; label: string }[];
  selected?: number;
  onSelect?: (index: number) => void;
}) {
  const { t, time, number } = useApp();
  const count = props.times.length;
  const max = Math.max(1, ...props.series.flatMap((item) => item.values));
  const plotWidth = CHART.width - CHART.left - CHART.right;
  const plotHeight = CHART.height - CHART.top - CHART.bottom;
  const x = (index: number) => CHART.left + (count > 1 ? (index / (count - 1)) * plotWidth : plotWidth / 2);
  const y = (value: number) => CHART.top + plotHeight - (value / max) * plotHeight;
  const slot = count > 0 ? plotWidth / count : plotWidth;
  const ticks = [0, max / 2, max];
  const labels = count === 0 ? [] : [...new Set([0, Math.floor((count - 1) / 2), count - 1])];
  const columns: Column<number>[] = [
    {
      id: "time",
      header: t("chart.time"),
      cell: (index) =>
        props.onSelect ? (
          <button
            type="button"
            className="min-h-6 text-link underline underline-offset-2"
            onClick={() => props.onSelect?.(index)}
          >
            {time(props.times[index] ?? "")}
          </button>
        ) : (
          time(props.times[index] ?? "")
        ),
    },
    ...props.series.map((item): Column<number> => ({
      id: item.id,
      header: item.label,
      align: "end",
      cell: (index) => number(item.values[index] ?? 0),
    })),
  ];
  return (
    <figure className="flex flex-col gap-3" data-testid="time-series">
      <figcaption className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted">
        <span className="font-semibold text-fg">{props.label}</span>
        <span>{t("chart.unit", { unit: props.unit })}</span>
        <span>{t("chart.source", { source: props.source })}</span>
        <span>{props.note}</span>
      </figcaption>
      <svg
        viewBox={`0 0 ${CHART.width} ${CHART.height}`}
        role="img"
        aria-label={props.label}
        className="h-auto w-full"
      >
        {ticks.map((tick) => (
          <g key={tick}>
            <line
              x1={CHART.left}
              x2={CHART.width - CHART.right}
              y1={y(tick)}
              y2={y(tick)}
              className="stroke-line"
              strokeWidth="1"
            />
            <text
              x={CHART.left - 6}
              y={y(tick) + 4}
              textAnchor="end"
              className="tabular fill-muted text-[11px]"
            >
              {number(Math.round(tick))}
            </text>
          </g>
        ))}
        {labels.map((index, position) => (
          <text
            key={index}
            x={x(index)}
            y={CHART.height - 8}
            textAnchor={position === 0 ? "start" : position === labels.length - 1 ? "end" : "middle"}
            className="tabular fill-muted text-[11px]"
          >
            {time(props.times[index] ?? "")}
          </text>
        ))}
        {(props.markers ?? []).map((marker, position) => (
          <g key={`${marker.index}-${position}`} data-testid="chart-marker">
            <line
              x1={x(marker.index)}
              x2={x(marker.index)}
              y1={CHART.top}
              y2={CHART.top + plotHeight}
              className="stroke-line-strong"
              strokeDasharray="3 3"
            />
            <path d={`M ${x(marker.index) - 4} ${CHART.top} h 8 l -4 6 z`} className="fill-muted" />
            <title>{marker.label}</title>
          </g>
        ))}
        {props.series.map((item) => (
          <polyline
            key={item.id}
            points={item.values
              .map((value, index) => `${x(index).toFixed(1)},${y(value).toFixed(1)}`)
              .join(" ")}
            fill="none"
            strokeWidth="2"
            strokeLinejoin="round"
            strokeDasharray={SERIES[item.tone].dash}
            className={SERIES[item.tone].stroke}
          />
        ))}
        {props.onSelect
          ? props.times.map((stamp, index) => (
              <rect
                key={stamp}
                x={CHART.left + index * slot}
                y={CHART.top}
                width={slot}
                height={plotHeight}
                onClick={() => props.onSelect?.(index)}
                className={cx(
                  "cursor-pointer",
                  props.selected === index ? "fill-accent-soft opacity-60" : "fill-transparent",
                )}
              />
            ))
          : null}
      </svg>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-fg" aria-label={t("chart.legend")}>
        {props.series.map((item) => (
          <li key={item.id} className="flex items-center gap-1.5">
            <svg viewBox="0 0 24 6" className="h-1.5 w-6" aria-hidden="true">
              <line
                x1="0"
                x2="24"
                y1="3"
                y2="3"
                strokeWidth="2"
                strokeDasharray={SERIES[item.tone].dash}
                className={SERIES[item.tone].stroke}
              />
            </svg>
            {item.label}
          </li>
        ))}
      </ul>
      <details>
        <summary className="min-h-6 cursor-pointer text-xs font-medium text-link">{t("chart.table")}</summary>
        <div className="mt-2">
          <DataTable
            label={t("chart.tableLabel", { name: props.label })}
            columns={columns}
            rows={props.times.map((_, index) => index)}
            rowKey={(index) => String(index)}
            selected={props.selected === undefined ? undefined : String(props.selected)}
          />
        </div>
      </details>
    </figure>
  );
}

export function BarList(props: {
  label: string;
  items: readonly { id: string; label: string; value: number; tone: SeriesTone }[];
}) {
  const { number } = useApp();
  const max = Math.max(1, ...props.items.map((item) => item.value));
  return (
    <ul aria-label={props.label} className="flex flex-col gap-2.5" data-testid="bar-list">
      {props.items.map((item) => (
        <li key={item.id} className="flex flex-col gap-1">
          <span className="flex items-baseline justify-between gap-3 text-sm">
            <span className="min-w-0 break-words text-fg">{item.label}</span>
            <span className="tabular font-medium text-fg">{number(item.value)}</span>
          </span>
          <svg viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true" className="h-1.5 w-full">
            <rect width="100" height="4" className="fill-raised" />
            <rect width={(item.value / max) * 100} height="4" className={SERIES[item.tone].fill} />
          </svg>
        </li>
      ))}
    </ul>
  );
}

export function StatTile(props: {
  label: string;
  value?: string;
  unit?: string;
  hint?: string;
  trend?: { values: readonly number[]; label: string };
  testId?: string;
}) {
  const { t } = useApp();
  return (
    <div className="flex min-w-0 flex-col px-4 py-3.5" data-testid={props.testId}>
      <dt className="truncate text-[13px] leading-5 font-medium text-muted" title={props.label}>
        {props.label}
      </dt>
      <dd className="mt-1.5 flex min-w-0 flex-wrap items-baseline gap-x-1.5">
        <span className="tabular min-w-0 text-[1.75rem] leading-8 font-semibold tracking-[-0.02em] break-all text-fg">
          {props.value ?? t("common.none")}
        </span>
        {props.value !== undefined && props.unit ? (
          <span className="text-xs text-muted">{props.unit}</span>
        ) : null}
        {props.trend ? <Sparkline values={props.trend.values} label={props.trend.label} /> : null}
      </dd>
      {props.hint ? <dd className="mt-1 text-xs leading-4 text-muted">{props.hint}</dd> : null}
    </div>
  );
}
