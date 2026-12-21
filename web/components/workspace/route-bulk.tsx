"use client";

import { useState } from "react";
import { useApp } from "@/components/app";
import { Checkbox } from "@/components/kit";
import type { Column } from "@/components/kit";
import { useToast } from "@/components/toast";
import { Button, ErrorNotice, Notice } from "@/components/ui";
import { api } from "@/lib/api/browser";
import { isApiError } from "@/lib/api/client";
import type { PolicyDraft, PolicyRoute } from "@/lib/api/types";

type Mode = "observe" | "enforce";

export function selectionColumn(
  label: (id: string) => string,
  header: string,
  checked: ReadonlySet<string>,
  onChange: (next: Set<string>) => void,
): Column<PolicyRoute> {
  return {
    id: "select",
    header,
    cell: (row) => (
      <Checkbox
        checked={checked.has(row.id)}
        onChange={(on) => {
          const next = new Set(checked);
          if (on) {
            next.add(row.id);
          } else {
            next.delete(row.id);
          }
          onChange(next);
        }}
        label={<span className="sr-only">{label(row.id)}</span>}
        testId="route-select"
      />
    ),
  };
}

export function RouteBulk(props: {
  site: string;
  draft: PolicyDraft;
  visible: readonly PolicyRoute[];
  checked: ReadonlySet<string>;
  onCheck: (next: Set<string>) => void;
  onChanged: () => void;
}) {
  const { t, label } = useApp();
  const toast = useToast();
  const [busy, setBusy] = useState<Mode | "">("");
  const [error, setError] = useState<unknown>(undefined);
  const [result, setResult] = useState<{
    changed: number;
    selected: number;
    mode: Mode;
    revision: number;
  } | null>(null);
  const selected = (props.draft.routes ?? [])
    .filter((route) => props.checked.has(route.id))
    .map((route) => route.id);
  const inView = props.visible.length > 0 && props.visible.every((route) => props.checked.has(route.id));

  function selectView(on: boolean) {
    const next = new Set(props.checked);
    for (const route of props.visible) {
      if (on) {
        next.add(route.id);
      } else {
        next.delete(route.id);
      }
    }
    props.onCheck(next);
  }

  async function apply(mode: Mode) {
    setBusy(mode);
    setError(undefined);
    setResult(null);
    try {
      const done = await api.policy.setModes(props.site, props.draft.revision, mode, selected);
      setResult({ changed: done.changed, selected: selected.length, mode, revision: done.draft.revision });
      toast("ok", t("endpoints.bulk.saved", { changed: done.changed }));
      props.onCheck(new Set());
      props.onChanged();
    } catch (failure) {
      setError(failure);
      if (isApiError(failure, "DRAFT_CHANGED")) {
        props.onChanged();
      }
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line p-3" data-testid="route-bulk">
      <div className="flex flex-wrap items-center gap-3">
        <Checkbox
          checked={inView}
          disabled={props.visible.length === 0 || busy !== ""}
          onChange={selectView}
          label={t("endpoints.bulk.selectAll")}
          testId="route-select-all"
        />
        <span className="tabular text-sm text-muted" data-testid="route-selected">
          {t("endpoints.bulk.selected", { n: selected.length })}
        </span>
        <Button
          disabled={selected.length === 0 || (busy !== "" && busy !== "observe")}
          busy={busy === "observe"}
          onClick={() => void apply("observe")}
          data-testid="route-bulk-observe"
        >
          {t("endpoints.bulk.observe")}
        </Button>
        <Button
          disabled={selected.length === 0 || (busy !== "" && busy !== "enforce")}
          busy={busy === "enforce"}
          onClick={() => void apply("enforce")}
          data-testid="route-bulk-enforce"
        >
          {t("endpoints.bulk.enforce")}
        </Button>
        {selected.length > 0 ? (
          <Button
            disabled={busy !== ""}
            onClick={() => props.onCheck(new Set())}
            data-testid="route-bulk-clear"
          >
            {t("endpoints.bulk.clear")}
          </Button>
        ) : null}
      </div>
      <p className="text-xs text-muted">{t("endpoints.bulk.hint")}</p>
      <ErrorNotice error={error} testId="route-bulk-error" />
      {result ? (
        <Notice
          tone="ok"
          title={t("endpoints.bulk.doneTitle", { changed: result.changed })}
          live="status"
          testId="route-bulk-result"
        >
          {t("endpoints.bulk.done", {
            changed: result.changed,
            selected: result.selected,
            mode: label("routeMode", result.mode),
            revision: result.revision,
          })}
        </Notice>
      ) : null}
    </div>
  );
}
