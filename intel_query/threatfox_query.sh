#!/usr/bin/env bash
# ThreatFox (abuse.ch) IOC query — defensive CTI only.
# Auth: HTTP header Auth-Key (reuses malwarebazaar/.apikey Community key; never printed).
# Does NOT submit IOCs; metadata/search only.
#
# Usage:
#   threatfox_query.sh search <ip|domain|url|ip:port> [exact]
#   threatfox_query.sh hash <md5|sha256>
#   threatfox_query.sh recent [days]          # days 1-7, default 1
#   threatfox_query.sh malware <name> [limit]
#   threatfox_query.sh tag <tag> [limit]
#   threatfox_query.sh ioc <id>
#
# Env:
#   TF_APIKEY_FILE  default: ./.abusech_apikey
#   TF_RAW_DIR      default: ./raw/threatfox
#   TF_API_URL      default: https://threatfox-api.abuse.ch/api/v1/

set -euo pipefail

API_URL="${TF_API_URL:-https://threatfox-api.abuse.ch/api/v1/}"
APIKEY_FILE="${TF_APIKEY_FILE:-./.abusech_apikey}"
RAW_DIR="${TF_RAW_DIR:-./raw/threatfox}"

usage() {
  cat <<'U' >&2
Usage:
  threatfox_query.sh search <ip|domain|url|ip:port> [exact]
  threatfox_query.sh hash <md5|sha256>
  threatfox_query.sh recent [days]
  threatfox_query.sh malware <name> [limit]
  threatfox_query.sh tag <tag> [limit]
  threatfox_query.sh ioc <id>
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

# Build JSON body via python to avoid injection / quoting issues
build_json() {
  python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])))' "$1"
}

case "$CMD" in
  search|search_ioc)
    TERM="${1:?search_term required}"
    EXACT_FLAG="${2:-}"
    if [[ "$EXACT_FLAG" == "exact" || "$EXACT_FLAG" == "true" ]]; then
      BODY="$(build_json "{\"query\":\"search_ioc\",\"search_term\":$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$TERM"),\"exact_match\":true}")"
    else
      BODY="$(build_json "{\"query\":\"search_ioc\",\"search_term\":$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$TERM")}")"
    fi
    SAFE="$(printf '%s' "$TERM" | tr -c 'A-Za-z0-9._:-' '_' | head -c 80)"
    OUT="$RAW_DIR/search_ioc_${SAFE}_${TS}.json"
    LABEL="search_ioc term=${TERM}"
    ;;
  hash|search_hash)
    HASH="${1:?hash required}"
    BODY="$(build_json "{\"query\":\"search_hash\",\"hash\":$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$HASH")}")"
    SAFE="$(printf '%s' "$HASH" | tr -c 'A-Za-z0-9' '_')"
    OUT="$RAW_DIR/search_hash_${SAFE}_${TS}.json"
    LABEL="search_hash hash=${HASH}"
    ;;
  recent|get_iocs)
    DAYS="${1:-1}"
    if ! [[ "$DAYS" =~ ^[1-7]$ ]]; then
      echo "error: days must be 1-7" >&2
      exit 2
    fi
    BODY="$(build_json "{\"query\":\"get_iocs\",\"days\":${DAYS}}")"
    OUT="$RAW_DIR/get_iocs_days${DAYS}_${TS}.json"
    LABEL="get_iocs days=${DAYS}"
    ;;
  malware|malwareinfo)
    MAL="${1:?malware name required}"
    LIMIT="${2:-50}"
    BODY="$(python3 -c 'import json,sys; print(json.dumps({"query":"malwareinfo","malware":sys.argv[1],"limit":int(sys.argv[2])}))' "$MAL" "$LIMIT")"
    SAFE="$(printf '%s' "$MAL" | tr -c 'A-Za-z0-9._-' '_')"
    OUT="$RAW_DIR/malwareinfo_${SAFE}_${TS}.json"
    LABEL="malwareinfo malware=${MAL} limit=${LIMIT}"
    ;;
  tag|taginfo)
    TAG="${1:?tag required}"
    LIMIT="${2:-50}"
    BODY="$(python3 -c 'import json,sys; print(json.dumps({"query":"taginfo","tag":sys.argv[1],"limit":int(sys.argv[2])}))' "$TAG" "$LIMIT")"
    SAFE="$(printf '%s' "$TAG" | tr -c 'A-Za-z0-9._-' '_')"
    OUT="$RAW_DIR/taginfo_${SAFE}_${TS}.json"
    LABEL="taginfo tag=${TAG} limit=${LIMIT}"
    ;;
  ioc)
    ID="${1:?id required}"
    BODY="$(build_json "{\"query\":\"ioc\",\"id\":${ID}}")"
    OUT="$RAW_DIR/ioc_${ID}_${TS}.json"
    LABEL="ioc id=${ID}"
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
  curl -sS --max-time 90 \
    -o "$OUT" -w '%{http_code}' \
    -H "Auth-Key: ${AUTH_KEY}" \
    -H 'Content-Type: application/json' \
    -d "$BODY" \
    "$API_URL"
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
data = obj.get("data")
if isinstance(data, list):
    print(f"data_count={len(data)}")
    if data and isinstance(data[0], dict):
        row = data[0]
        for k in ["id", "ioc", "ioc_type", "threat_type", "malware_printable", "confidence_level", "first_seen", "tags"]:
            if k in row and row[k] is not None:
                v = row[k]
                if isinstance(v, (list, dict)):
                    v = json.dumps(v, ensure_ascii=False)[:120]
                print(f"sample0.{k}={v}")
elif isinstance(data, dict):
    print("data_count=1")
    for k in ["id", "ioc", "ioc_type", "threat_type", "malware_printable", "confidence_level", "first_seen"]:
        if k in data and data[k] is not None:
            print(f"data.{k}={data[k]}")
PY
fi

echo "$OUT"
