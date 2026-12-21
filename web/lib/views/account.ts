export const PASSWORD_MIN = 12;
const TOKEN = /^[A-Za-z0-9._-]{8,512}$/;

export function passwordProblem(password: string): boolean {
  const points = [...password];
  return points.length < PASSWORD_MIN || points.every((point) => point === points[0]);
}

export function tokenShape(raw: unknown): string {
  return typeof raw === "string" && TOKEN.test(raw) ? raw : "";
}
