#!/bin/sh
set -eu
want=$(sha256sum package.json package-lock.json | sha256sum | cut -d' ' -f1)
have=$(cat node_modules/.lockhash 2>/dev/null || true)
if [ "$want" != "$have" ]; then
  npm ci --no-audit --no-fund
  printf '%s' "$want" > node_modules/.lockhash
fi
