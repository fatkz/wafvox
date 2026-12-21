#!/bin/sh
set -eu
dir=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
  -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
  -keyout "$dir/key.pem" -out "$dir/cert.pem" >/dev/null 2>&1
export TLS_CERT_FILE="$dir/cert.pem" TLS_KEY_FILE="$dir/key.pem"
exec node server.mjs serve
