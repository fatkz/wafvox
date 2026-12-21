import type { Marker } from "../api/insight.ts";

export interface PlacedMarker {
  index: number;
  at: string;
  kind: string;
  label: string;
  restored: string;
}

export function listMarkers(items: readonly Marker[] | null): PlacedMarker[] {
  return [...(items ?? [])]
    .sort((left, right) => Date.parse(left.at) - Date.parse(right.at))
    .map((item) => ({
      index: -1,
      at: item.at,
      kind: item.kind,
      label: item.version_label,
      restored: item.restored_label ?? "",
    }));
}

export function placeMarkers(
  times: readonly string[],
  stepSeconds: number,
  items: readonly Marker[] | null,
): PlacedMarker[] {
  const first = Date.parse(times[0] ?? "");
  const step = stepSeconds * 1000;
  if (times.length === 0 || Number.isNaN(first) || step <= 0) {
    return [];
  }
  const end = first + times.length * step;
  return (items ?? [])
    .map((item) => ({ item, at: Date.parse(item.at) }))
    .filter(({ at }) => at >= first && at < end)
    .sort((left, right) => left.at - right.at)
    .map(({ item, at }) => ({
      index: Math.floor((at - first) / step),
      at: item.at,
      kind: item.kind,
      label: item.version_label,
      restored: item.restored_label ?? "",
    }));
}
