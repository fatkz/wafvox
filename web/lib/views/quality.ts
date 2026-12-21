const ACTIONS = ["allow", "block"] as const;
const VERDICTS = ["plausible", "uncertain", "contradicts", "unscored"] as const;

export interface MatrixRow {
  local_action: string;
  cells: { verdict: string; count: number; agreement: string }[];
}

export function matrix(
  cells: readonly { local_action: string; verdict: string; agreement: string; count: number }[] | null,
): MatrixRow[] {
  return ACTIONS.map((action) => ({
    local_action: action,
    cells: VERDICTS.map((verdict) => {
      const found = (cells ?? []).find((cell) => cell.local_action === action && cell.verdict === verdict);
      return {
        verdict,
        count: found?.count ?? 0,
        agreement: found && found.count > 0 ? found.agreement : "",
      };
    }),
  }));
}

export function share(part: number, whole: number): string | null {
  return whole > 0 ? ((part / whole) * 100).toFixed(1) : null;
}

export function scoreText(score: number): string {
  return score.toFixed(2);
}
