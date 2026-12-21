#!/bin/sh
set -u
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
out=${INSTALL_LOG_DIR:-$root/reports/platform/install}
mkdir -p "$out"
status=0
pass() { printf 'PASS %s\n' "$1"; }
fail() { printf 'FAIL %s: %s\n' "$1" "$2"; status=1; }
run() {
  name=$1
  shift
  printf '==> %s\n' "$name"
  if "$@" > "$out/$name.log" 2>&1; then
    pass "$name"
  else
    fail "$name" "exit code $?, last lines of $out/$name.log follow"
    tail -n 40 "$out/$name.log" | sed 's/^/    /'
  fi
}
setting() {
  value=$(grep -E "^$1=" .env 2>/dev/null | tail -n 1 | cut -d= -f2-)
  printf '%s' "${value:-$2}"
}
fetch() {
  curl -sS -o "$out/$1.body" -w '%{http_code}' --connect-timeout 10 --max-time 30 --cacert .local/pki/ca.crt "$2" 2> "$out/$1.err" || true
}

if [ -f .env ]; then
  pass "configuration (.env kept)"
else
  cp .env.example .env && chmod 600 .env && pass "configuration (.env from .env.example)"
fi
run demo make demo
run smoke make smoke
web=$(setting WEB_PORT 8442)

printf '==> setup status\n'
code=$(fetch setup-api "https://localhost:$web/api/v1/setup")
case "$code" in
  200) pass "setup status: GET https://localhost:$web/api/v1/setup answered 200: $(head -c 300 "$out/setup-api.body")" ;;
  000) fail "setup status" "GET https://localhost:$web/api/v1/setup got no answer: $(head -c 300 "$out/setup-api.err")" ;;
  *) fail "setup status" "GET https://localhost:$web/api/v1/setup answered $code: $(head -c 300 "$out/setup-api.body")" ;;
esac

printf '==> setup link\n'
link=$(grep -Eo 'https://[A-Za-z0-9.:-]+/setup[^[:space:]]*' "$out/demo.log" 2>/dev/null | tail -n 1)
if [ -z "$link" ]; then
  fail "setup link" "make demo printed no https://.../setup link: $(grep -i 'setup' "$out/demo.log" 2>/dev/null | tail -n 3 | tr '\n' ' ')"
else
  shown=$(printf '%s' "$link" | sed 's/token=[^&]*/token=[redacted]/')
  case "$link" in
    "https://localhost:$web/"*)
      code=$(fetch setup-page "$link")
      if [ "$code" = 200 ]; then
        pass "setup link: $shown points at the panel and answered 200"
      else
        fail "setup link" "$shown answered $code"
      fi
      ;;
    *) fail "setup link" "$shown does not point at the panel https://localhost:$web" ;;
  esac
fi

for file in "$out"/*.log; do
  [ -f "$file" ] || continue
  sed 's/token=[A-Za-z0-9_-]*/token=[redacted]/g' "$file" > "$file.clean" && mv "$file.clean" "$file"
done

run down make down
if [ "$status" -eq 0 ]; then
  rm -f "$out"/*.body "$out"/*.err
  printf 'Clean installation passed.\n'
else
  printf 'Clean installation failed, logs in %s\n' "$out"
fi
exit "$status"
