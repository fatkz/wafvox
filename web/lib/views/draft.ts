export interface UrlDraft<K extends string> {
  keys: string[];
  text: Record<K, string>;
}

function keyOf<K extends string>(applied: Record<K, string>): string {
  return JSON.stringify(Object.entries(applied).sort(([left], [right]) => left.localeCompare(right)));
}

function live<K extends string>(draft: UrlDraft<K> | null, key: string): draft is UrlDraft<K> {
  return draft !== null && draft.keys.includes(key);
}

export function draftText<K extends string>(
  draft: UrlDraft<K> | null,
  applied: Record<K, string>,
): Record<K, string> {
  return live(draft, keyOf(applied)) ? draft.text : applied;
}

export function editDraft<K extends string>(
  draft: UrlDraft<K> | null,
  applied: Record<K, string>,
  patch: Partial<Record<K, string>>,
): UrlDraft<K> {
  const key = keyOf(applied);
  return live(draft, key)
    ? { keys: draft.keys, text: { ...draft.text, ...patch } }
    : { keys: [key], text: { ...applied, ...patch } };
}

export function commitDraft<K extends string>(
  draft: UrlDraft<K> | null,
  applied: Record<K, string>,
  next: Record<K, string>,
): UrlDraft<K> {
  const key = keyOf(applied);
  const kept = live(draft, key) ? draft.keys.slice(draft.keys.indexOf(key)) : [key];
  return { keys: [...kept, keyOf(next)], text: next };
}
