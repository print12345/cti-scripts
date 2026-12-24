#!/usr/bin/env bash
# URLhaus (abuse.ch) malicious URL / payload metadata — defensive CTI only.
# Auth: HTTP header Auth-Key (reuses malwarebazaar/.apikey; never printed).
# Does NOT download malware payloads (no download endpoint).
#
# Usage:
#   urlhaus_query.sh url <url>
#   urlhaus_query.sh host <hostname>
#   urlhaus_query.sh hash <md5|sha256>     # payload metadata
#
# Env:
#   UH_APIKEY_FILE  default: ./.abusech_apikey
#   UH_RAW_DIR      default: ./raw/urlhaus
#   UH_API_BASE     default: https://urlhaus-api.abuse.ch/v1

set -euo pipefail

API_BASE="${UH_API_BASE:-https://urlhaus-api.abuse.ch/v1}"
APIKEY_FILE="${UH_APIKEY_FILE:-./.abusech_apikey}"
RAW_DIR="${UH_RAW_DIR:-./raw/urlhaus}"

usage() {
  cat <<'U' >&2
Usage:
  urlhaus_query.sh url <url>
  urlhaus_query.sh host <hostname>
  urlhaus_query.sh hash <md5|sha256>
U
  exit 2
}

[[ $# -ge 1 ]] || usage
CMD="$1"
shift || true

if [[ ! -f "$APIKEY_FILE" ]]; then
  echo "error: apikey file missing: $APIKEY_FILE" >&2
  exit 1
fi
AUTH_KEY="$(tr -d '[:space:]' < "$APIKEY_FILE")"
if [[ -z "$AUTH_KEY" ]]; then
  echo "error: apikey file empty" >&2
  exit 1
fi
set +x
unset -v HISTFILE 2>/dev/null || true

mkdir -p "$RAW_DIR"
TS="$(date +%Y%m%d_%H%M%S)"

case "$CMD" in
  url)
    URL="${1:?url required}"
    ENDPOINT="${API_BASE}/url/"
    # form-urlencoded
    POST_ARGS=(-d "url=${URL}")
    SAFE="$(printf '%s' "$URL" | tr -c 'A-Za-z0-9._-' '_' | head -c 80)"
    OUT="$RAW_DIR/url_${SAFE}_${TS}.json"
    LABEL="url lookup"
    ;;
  host)
    HOST="${1:?host required}"
    ENDPOINT="${API_BASE}/host/"
    POST_ARGS=(-d "host=${HOST}")
    SAFE="$(printf '%s' "$HOST" | tr -c 'A-Za-z0-9._-' '_')"
    OUT="$RAW_DIR/host_${SAFE}_${TS}.json"
    LABEL="host=${HOST}"
    ;;
  hash|payload)
    HASH="${1:?hash required}"
    ENDPOINT="${API_BASE}/payload/"
    if [[ ${#HASH} -eq 32 ]]; then
      POST_ARGS=(-d "md5_hash=${HASH}")
    elif [[ ${#HASH} -eq 64 ]]; then
      POST_ARGS=(-d "sha256_hash=${HASH}")
    else
      echo "error: hash must be md5 (32) or sha256 (64)" >&2
      exit 2
    fi
    SAFE="$(printf '%s' "$HASH" | tr -c 'A-Za-z0-9' '_')"
    OUT="$RAW_DIR/payload_${SAFE}_${TS}.json"
    LABEL="payload hash=${HASH}"
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    echo "error: unknown command: $CMD" >&2
    usage
    ;;
esac

HTTP_CODE="$(
  curl -sS --max-time 60 \
    -o "$OUT" -w '%{http_code}' \
    -H "Auth-Key: ${AUTH_KEY}" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    "${POST_ARGS[@]}" \
    "$ENDPOINT"
)"
AUTH_KEY=''
unset AUTH_KEY

echo "http_code=${HTTP_CODE} query=${LABEL} out=${OUT}" >&2

if [[ "$HTTP_CODE" != "200" ]]; then
  HEAD="$(head -c 400 "$OUT" 2>/dev/null | tr '\n' ' ' || true)"
  echo "error: non-200 response summary: ${HEAD}" >&2
  exit 1
fi

if command -v python3 >/dev/null 2>&1; then
  python3 - "$OUT" <<'PY' >&2
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding="utf-8", errors="replace") as f:
        obj = json.load(f)
except Exception as e:
    print(f"parse_error={e}")
    sys.exit(0)
status = obj.get("query_status")
print(f"query_status={status}")
for k in ["id", "url", "url_status", "host", "threat", "blacklists", "date_added",
          "md5_hash", "sha256_hash", "file_type", "signature", "url_count"]:
    if k in obj and obj[k] is not None:
        v = obj[k]
        if isinstance(v, (list, dict)):
            v = json.dumps(v, ensure_ascii=False)[:160]
        print(f"{k}={v}")
urls = obj.get("urls")
if isinstance(urls, list):
    print(f"urls_count={len(urls)}")
PY
fi

echo "$OUT"
