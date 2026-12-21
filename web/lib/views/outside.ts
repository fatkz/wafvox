export interface Point {
  x: number;
  y: number;
}

export interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

export interface Press {
  self: boolean;
  point: Point;
}

export interface Candidate {
  key: string;
  box: Box;
}

export function contains(box: Box, point: Point): boolean {
  return point.x >= box.left && point.x < box.right && point.y >= box.top && point.y < box.bottom;
}

export function outsidePress(panel: Box, down: Press | null, up: Press): boolean {
  return down !== null && down.self && up.self && !contains(panel, down.point) && !contains(panel, up.point);
}

export function rowAt(
  point: Point,
  rows: readonly Candidate[],
  clips: readonly Box[],
  covers: readonly Box[],
): string | null {
  if (clips.some((clip) => !contains(clip, point)) || covers.some((cover) => contains(cover, point))) {
    return null;
  }
  return rows.find((row) => contains(row.box, point))?.key ?? null;
}

export function afterOutsidePress(current: string, hit: string | null): string {
  return hit !== null && hit !== current ? hit : "";
}
