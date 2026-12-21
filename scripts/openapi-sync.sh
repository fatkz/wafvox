#!/bin/sh
{ set +x; } 2>/dev/null
set -eu

usage() {
	printf '%s\n' "usage: WAFVOX_API_KEY=... sh scripts/openapi-sync.sh --url https://panel.example.com:8443 --org ORG_ID --site SITE_ID --file openapi.yaml [--apply] [--strict] [--mode observe|enforce] [--cacert FILE]" >&2
	exit 2
}

fail() {
	printf 'openapi-sync: %s\n' "$1" >&2
	exit "${2:-1}"
}

url= org= site= file= apply=false strict=false mode=observe cacert=
while [ $# -gt 0 ]; do
	case "$1" in
	--url) [ $# -ge 2 ] || usage; url=$2; shift 2 ;;
	--org) [ $# -ge 2 ] || usage; org=$2; shift 2 ;;
	--site) [ $# -ge 2 ] || usage; site=$2; shift 2 ;;
	--file) [ $# -ge 2 ] || usage; file=$2; shift 2 ;;
	--mode) [ $# -ge 2 ] || usage; mode=$2; shift 2 ;;
	--cacert) [ $# -ge 2 ] || usage; cacert=$2; shift 2 ;;
	--apply) apply=true; shift ;;
	--strict) strict=true; shift ;;
	*) usage ;;
	esac
done

[ -n "$url" ] && [ -n "$org" ] && [ -n "$site" ] && [ -n "$file" ] || usage
case "$url" in
https://*) ;;
*) fail "the panel URL must start with https://" 2 ;;
esac
case "$url" in
*[!A-Za-z0-9.:/_-]* | https:///*) fail "the panel URL contains characters that are not allowed" 2 ;;
esac
url=${url%/}
uuid='^[0-9a-f]\{8\}-[0-9a-f]\{4\}-[0-9a-f]\{4\}-[0-9a-f]\{4\}-[0-9a-f]\{12\}$'
printf '%s\n' "$org" | grep -q "$uuid" || fail "--org must be an organisation id" 2
printf '%s\n' "$site" | grep -q "$uuid" || fail "--site must be a site id" 2
case "$mode" in
observe | enforce) ;;
*) fail "--mode must be observe or enforce" 2 ;;
esac
[ -f "$file" ] && [ -r "$file" ] || fail "cannot read $file" 2
[ "$(wc -c <"$file")" -le 1048576 ] || fail "the document is larger than 1 MiB" 2
[ -z "$cacert" ] || [ -r "$cacert" ] || fail "cannot read $cacert" 2
key=${WAFVOX_API_KEY:-}
[ -n "$key" ] || fail "WAFVOX_API_KEY is not set" 2
case "$key" in
wafk_*) ;;
*) fail "WAFVOX_API_KEY is not a management key" 2 ;;
esac
case "$key" in
*[!A-Za-z0-9_]*) fail "WAFVOX_API_KEY is not a management key" 2 ;;
esac
command -v curl >/dev/null 2>&1 || fail "curl is required" 2

umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

escaped=$(LC_ALL=C awk '
{
	line = $0
	sub(/\r$/, "", line)
	if (NR > 1) printf "%s", "\\n"
	count = length(line)
	for (at = 1; at <= count; at++) {
		c = substr(line, at, 1)
		if (c == "\\") printf "%s", "\\\\"
		else if (c == "\"") printf "%s", "\\\""
		else if (c == "\t") printf "%s", "\\t"
		else if (c ~ /[[:cntrl:]]/) exit 1
		else printf "%s", c
	}
}
' "$file") || fail "the document contains control characters" 2

endpoint="$url/api/v1/orgs/$org/sites/$site/policy/import/openapi"

send() {
	printf '{"document":"%s","mode":"%s","apply":%s%s}' "$escaped" "$mode" "$1" "$2" >"$work/request.json"
	set -- --silent --show-error --fail-with-body --proto =https --max-time 120 --request POST \
		--header "Content-Type: application/json" --header "Accept: application/json" \
		--data-binary "@$work/request.json" --output "$work/response.json"
	[ -z "$cacert" ] || set -- "$@" --cacert "$cacert"
	if ! printf 'header = "Authorization: Bearer %s"\n' "$key" | curl --config - "$@" "$endpoint"; then
		[ -s "$work/response.json" ] && sed -n 's/.*"code":"\([A-Z_]*\)".*/openapi-sync: rejected with \1/p' "$work/response.json" >&2
		fail "the request to the panel failed"
	fi
}

issues() {
	tr -d '\n' <"$work/response.json" |
		sed -n "s/.*\"$1\":\\[\\(.*\\)\\],\"$2\".*/\\1/p" |
		awk '{ gsub(/\},\{/, "}\n{"); print }' |
		sed -n 's/.*"pointer":"\([^"]*\)","code":"\([^"]*\)".*/  \2 \1/p'
}

send false ""
response=$(tr -d '\n' <"$work/response.json")
routes=$(printf '%s\n' "$response" | awk '{ total += gsub(/"additional_query":/, "") } END { print total + 0 }')
revision=$(printf '%s' "$response" | sed -n 's/.*,"revision":\([0-9][0-9]*\)}$/\1/p')
source=$(printf '%s' "$response" | sed -n 's/.*"format":"\([a-z]*\)","format_version":"\([^"]*\)".*/\1 \2/p')
[ -n "$revision" ] || fail "the panel answer was not understood"
warnings=$(issues unsupported conflicts)
conflicts=$(issues conflicts truncated)
case "$response" in
*'"truncated":true'*) warnings="$warnings
  truncated: more findings than the panel lists" ;;
esac
printf 'source: %s\nroutes to add: %s\ndraft revision: %s\n' "$source" "$routes" "$revision"
warnings=$(printf '%s\n' "$warnings" | sed '/^$/d')
if [ -n "$warnings" ]; then
	printf 'left out:\n%s\n' "$warnings"
fi
if [ -n "$conflicts" ]; then
	printf 'conflicts:\n%s\n' "$conflicts"
fi
if [ "$strict" = true ] && [ -n "$warnings$conflicts" ]; then
	fail "the document has parts that cannot be imported (--strict)" 3
fi
if [ "$apply" != true ]; then
	printf 'preview only; run with --apply to write the draft\n'
	exit 0
fi
if [ "$routes" = 0 ]; then
	printf 'nothing to add\n'
	exit 0
fi
send true ",\"revision\":$revision"
response=$(tr -d '\n' <"$work/response.json")
case "$response" in
*'"applied":true'*) ;;
*) fail "the draft was not changed" ;;
esac
printf 'added to the draft: %s routes, draft revision %s; nothing was published\n' "$routes" "$(printf '%s' "$response" | sed -n 's/.*,"revision":\([0-9][0-9]*\)}$/\1/p')"
