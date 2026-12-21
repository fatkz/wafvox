"use client";

import { useCallback, useEffect, useEffectEvent, useRef, useState } from "react";
import type { RefObject, SyntheticEvent } from "react";
import { outsidePress } from "@/lib/views/outside";
import type { Point, Press } from "@/lib/views/outside";

interface Loaded<T> {
  key: string;
  data?: T;
  error?: unknown;
}

export interface LoadState<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => void;
  replace: (data: T) => void;
}

export function useLoad<T>(
  key: string | null,
  load: (signal: AbortSignal) => Promise<T>,
  version = 0,
): LoadState<T> {
  const [state, setState] = useState<Loaded<T>>({ key: "" });
  const [tick, setTick] = useState(0);
  const run = useEffectEvent(load);
  useEffect(() => {
    if (key === null) {
      return;
    }
    const controller = new AbortController();
    run(controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) {
          setState({ key, data });
        }
      },
      (error: unknown) => {
        if (!controller.signal.aborted) {
          setState((previous) => (previous.key === key ? { ...previous, error } : { key, error }));
        }
      },
    );
    return () => controller.abort();
  }, [key, tick, version]);
  const current = key !== null && state.key === key ? state : undefined;
  const reload = useCallback(() => setTick((value) => value + 1), []);
  const replace = useCallback(
    (data: T) => {
      if (key !== null) {
        setState({ key, data });
      }
    },
    [key],
  );
  return {
    data: current?.data,
    error: current?.error,
    loading: key !== null && current === undefined,
    reload,
    replace,
  };
}

const TAB_STOPS = "a[href], button, input, select, textarea, summary, [tabindex]";

function tabStops(dialog: HTMLDialogElement): HTMLElement[] {
  return [...dialog.querySelectorAll<HTMLElement>(TAB_STOPS)].filter((item) => {
    if (item.closest("dialog") !== dialog || item.tabIndex < 0 || item.matches(":disabled")) {
      return false;
    }
    if (item instanceof HTMLInputElement && item.type === "radio" && item.name !== "" && !item.checked) {
      const group = [...dialog.querySelectorAll<HTMLInputElement>("input[type='radio']")].filter(
        (radio) => radio.name === item.name && radio.form === item.form,
      );
      if (group.some((radio) => radio.checked) || group[0] !== item) {
        return false;
      }
    }
    return item.getClientRects().length > 0;
  });
}

function wrapFocus(dialog: HTMLDialogElement, event: KeyboardEvent): void {
  if (event.key !== "Tab" || event.altKey || event.ctrlKey || event.metaKey) {
    return;
  }
  const active = document.activeElement;
  if (active instanceof Element && active !== dialog && active.closest("dialog") !== dialog) {
    return;
  }
  const stops = tabStops(dialog);
  const first = stops[0];
  const last = stops.at(-1);
  if (first === undefined || last === undefined) {
    event.preventDefault();
    return;
  }
  if (event.shiftKey && (active === first || active === dialog)) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && active === last) {
    event.preventDefault();
    first.focus();
  }
}

export function modalEvents(onClose: () => void) {
  return {
    onCancel: (event: SyntheticEvent<HTMLDialogElement>) => {
      if (event.target === event.currentTarget) {
        event.preventDefault();
        onClose();
      }
    },
    onClose: (event: SyntheticEvent<HTMLDialogElement>) => {
      if (event.target === event.currentTarget && !event.currentTarget.open) {
        onClose();
      }
    },
  };
}

export function useModal(open: boolean) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const node = ref.current;
    if (node === null) {
      return;
    }
    if (open && !node.open) {
      node.showModal();
    }
    if (!open && node.open) {
      node.close();
    }
    if (!open) {
      return;
    }
    const onKey = (event: KeyboardEvent) => wrapFocus(node, event);
    node.addEventListener("keydown", onKey);
    return () => node.removeEventListener("keydown", onKey);
  }, [open]);
  return ref;
}

export function useOutsidePress(
  ref: RefObject<HTMLDialogElement | null>,
  active: boolean,
  action: (point: Point) => void,
): void {
  const run = useEffectEvent(action);
  useEffect(() => {
    const node = ref.current;
    if (!active || node === null) {
      return;
    }
    let began: Press | null = null;
    const press = (event: MouseEvent): Press => ({
      self: event.target === node,
      point: { x: event.clientX, y: event.clientY },
    });
    const onDown = (event: PointerEvent) => {
      began = event.button === 0 ? press(event) : null;
    };
    const onClick = (event: MouseEvent) => {
      const ended = press(event);
      const down = began;
      began = null;
      if (outsidePress(node.getBoundingClientRect(), down, ended)) {
        run(ended.point);
      }
    };
    node.addEventListener("pointerdown", onDown);
    node.addEventListener("click", onClick);
    return () => {
      node.removeEventListener("pointerdown", onDown);
      node.removeEventListener("click", onClick);
    };
  }, [ref, active]);
}

export function useInterval(active: boolean, milliseconds: number, action: () => void): void {
  const run = useEffectEvent(action);
  useEffect(() => {
    if (!active) {
      return;
    }
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        run();
      }
    }, milliseconds);
    return () => window.clearInterval(timer);
  }, [active, milliseconds]);
}

export function useFocusOnChange<T extends HTMLElement>(token: string | number) {
  const ref = useRef<T>(null);
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    ref.current?.focus();
  }, [token]);
  return ref;
}
