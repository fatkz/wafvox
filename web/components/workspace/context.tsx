"use client";

import {
  createContext,
  startTransition,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useOptimistic,
  useState,
} from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import type { ReactNode } from "react";
import { useInterval, useLoad } from "@/components/hooks";
import { commitDraft, draftText, editDraft } from "@/lib/views/draft";
import type { UrlDraft } from "@/lib/views/draft";
import type { LoadState } from "@/components/hooks";
import {
  ErrorState,
  ForbiddenState,
  LoadingState,
  OfflineState,
  isForbidden,
  isOffline,
} from "@/components/kit";
import { useSession } from "@/components/session";
import type { Environment } from "@/lib/api/types";
import { cleanFilter, decodeFilters, mergeQuery } from "@/lib/filters";
import type { FilterSchema, FilterValues } from "@/lib/filters";
import { parseRange, writeRange } from "@/lib/range";
import type { RangeValue } from "@/lib/range";

const ENVIRONMENT_STORE = "waf.environment.";
const LIVE_INTERVAL = 15_000;
const UUID = { kind: "text", pattern: /^[0-9a-f-]{36}$/, max: 36 } as const;

interface WorkspaceValue {
  range: RangeValue;
  setRange: (next: RangeValue) => void;
  environments: Environment[];
  environment: string;
  setEnvironment: (id: string) => void;
  paused: boolean;
  setPaused: (next: boolean) => void;
  lastUpdated: string;
  disconnected: boolean;
  version: number;
  refresh: () => void;
  succeeded: () => void;
  failed: (error: unknown) => void;
}

const WorkspaceContext = createContext<WorkspaceValue | null>(null);

function stored(key: string): string {
  try {
    return window.localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

function store(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    return;
  }
}

const intent = { path: "", shown: "", latest: "", issued: [] as string[] };

function observeQuery(pathname: string, query: string): void {
  if (intent.path === pathname && intent.shown === query) {
    return;
  }
  const index = intent.path === pathname ? intent.issued.lastIndexOf(query) : -1;
  intent.path = pathname;
  intent.shown = query;
  if (index < 0) {
    intent.latest = query;
    intent.issued = [];
  } else {
    intent.issued = intent.issued.slice(index + 1);
  }
}

function useQueryWriter(): [string, (change: (query: string) => string) => void] {
  const router = useRouter();
  const pathname = usePathname();
  const query = useSearchParams().toString();
  const [shown, setShown] = useOptimistic(query);
  useEffect(() => observeQuery(pathname, query), [pathname, query]);
  const write = useCallback(
    (change: (query: string) => string) => {
      if (intent.path !== pathname) {
        observeQuery(pathname, query);
      }
      const next = change(intent.latest);
      if (next !== intent.latest || intent.issued.length > 0) {
        intent.issued.push(next);
      }
      intent.latest = next;
      startTransition(() => {
        setShown(next);
        router.replace(next === "" ? pathname : `${pathname}?${next}`, { scroll: false });
      });
    },
    [router, pathname, query, setShown],
  );
  return [shown, write];
}

export function WorkspaceProvider(props: { children: ReactNode }) {
  const [, write] = useQueryWriter();
  const search = useSearchParams();
  const { org, sites } = useSession();
  const orgId = org?.organization_id ?? "";
  const [choice, setChoice] = useState<{ org: string; id: string } | null>(null);
  const [paused, setPaused] = useState(false);
  const [lastUpdated, setLastUpdated] = useState("");
  const [failing, setFailing] = useState(false);
  const [online, setOnline] = useState(true);
  const [version, setVersion] = useState(0);

  useEffect(() => {
    const update = () => setOnline(window.navigator.onLine);
    window.addEventListener("online", update);
    window.addEventListener("offline", update);
    return () => {
      window.removeEventListener("online", update);
      window.removeEventListener("offline", update);
    };
  }, []);

  const environments = useMemo(() => {
    const seen: Record<string, Environment> = {};
    for (const item of sites ?? []) {
      seen[item.environment.id] = item.environment;
    }
    return Object.values(seen).sort((left, right) => left.name.localeCompare(right.name));
  }, [sites]);

  const wanted = choice !== null && choice.org === orgId ? choice.id : null;
  const environment = useMemo(() => {
    const id = wanted ?? cleanFilter(UUID, stored(ENVIRONMENT_STORE + orgId));
    return environments.some((item) => item.id === id) ? id : "";
  }, [wanted, orgId, environments]);

  const range = useMemo(() => parseRange(search), [search]);

  const setRange = useCallback((next: RangeValue) => write((query) => writeRange(query, next)), [write]);

  const setEnvironment = useCallback(
    (id: string) => {
      store(ENVIRONMENT_STORE + orgId, id);
      setChoice({ org: orgId, id });
    },
    [orgId],
  );

  const refresh = useCallback(() => setVersion((value) => value + 1), []);
  const succeeded = useCallback(() => {
    setLastUpdated(new Date().toISOString());
    setFailing(false);
  }, []);
  const failed = useCallback((error: unknown) => {
    if (isOffline(error)) {
      setFailing(true);
    }
  }, []);

  const value = useMemo<WorkspaceValue>(
    () => ({
      range,
      setRange,
      environments,
      environment,
      setEnvironment,
      paused,
      setPaused,
      lastUpdated,
      disconnected: failing || !online,
      version,
      refresh,
      succeeded,
      failed,
    }),
    [
      range,
      setRange,
      environments,
      environment,
      setEnvironment,
      paused,
      lastUpdated,
      failing,
      online,
      version,
      refresh,
      succeeded,
      failed,
    ],
  );
  return <WorkspaceContext.Provider value={value}>{props.children}</WorkspaceContext.Provider>;
}

export function useWorkspace(): WorkspaceValue {
  const value = useContext(WorkspaceContext);
  if (value === null) {
    throw new Error("WorkspaceProvider missing");
  }
  return value;
}

export function useResource<T>(
  key: string | null,
  load: (signal: AbortSignal) => Promise<T>,
  options?: { live?: boolean },
): LoadState<T> {
  const { version, paused, succeeded, failed } = useWorkspace();
  const state = useLoad(
    key,
    async (signal) => {
      try {
        const data = await load(signal);
        succeeded();
        return data;
      } catch (error) {
        failed(error);
        throw error;
      }
    },
    version,
  );
  useInterval(options?.live === true && !paused && key !== null, LIVE_INTERVAL, state.reload);
  return state;
}

export function ResourceView<T>(props: {
  state: LoadState<T>;
  isEmpty?: (data: T) => boolean;
  empty?: ReactNode;
  rows?: number;
  children: (data: T) => ReactNode;
}) {
  const { lastUpdated } = useWorkspace();
  const { data, error, reload } = props.state;
  const problem =
    error === undefined ? null : isForbidden(error) ? (
      <ForbiddenState />
    ) : isOffline(error) ? (
      <OfflineState lastAt={lastUpdated} onRetry={reload} />
    ) : (
      <ErrorState error={error} onRetry={reload} />
    );
  if (data === undefined) {
    return problem ?? <LoadingState rows={props.rows} />;
  }
  return (
    <>
      {problem}
      {props.isEmpty?.(data) ? props.empty : props.children(data)}
    </>
  );
}

export function useCursor(current: string, write: (cursor: string) => void) {
  const [trail, setTrail] = useState<string[]>([]);
  return {
    reset: () => setTrail([]),
    previous:
      current === ""
        ? undefined
        : () => {
            write(trail.at(-1) ?? "");
            setTrail(trail.slice(0, -1));
          },
    next: (cursor: string | number | null | undefined) =>
      cursor === null || cursor === undefined || cursor === ""
        ? undefined
        : () => {
            setTrail(current === "" ? [] : [...trail, current]);
            write(String(cursor));
          },
  };
}

export function useUrlDraft<K extends string>(applied: Record<K, string>) {
  const [draft, setDraft] = useState<UrlDraft<K> | null>(null);
  return {
    text: draftText(draft, applied),
    edit: (patch: Partial<Record<K, string>>) => setDraft(editDraft(draft, applied, patch)),
    commit: (next: Record<K, string>) => setDraft(commitDraft(draft, applied, next)),
  };
}

export function useUrlFilters<S extends FilterSchema>(
  schema: S,
): [FilterValues<S>, (patch: Partial<FilterValues<S>>) => void] {
  const [query, write] = useQueryWriter();
  const values = useMemo(() => decodeFilters(schema, new URLSearchParams(query)), [schema, query]);
  const update = useCallback(
    (patch: Partial<FilterValues<S>>) =>
      write((current) =>
        mergeQuery(current, schema, {
          ...decodeFilters(schema, new URLSearchParams(current)),
          ...patch,
        }),
      ),
    [write, schema],
  );
  return [values, update];
}
