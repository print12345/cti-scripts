#!/usr/bin/env bash
# Thin dispatcher for free public intel sources (defensive CTI).
# Subcommands: threatfox | urlhaus | urlscan | feodo | otx
#
# Examples:
#   public_intel_query.sh threatfox search 1.2.3.4 exact
#   public_intel_query.sh urlhaus host example.com
#   public_intel_query.sh urlscan domain example.com
#   public_intel_query.sh feodo recommended
#   public_intel_query.sh otx domain example.com   # needs OTX_APIKEY_FILE if key present
#
# Raw: ./raw/<source>/
# Keys: never printed; abuse.ch reuses malwarebazaar/.apikey

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${CTI_ROOT:-$PWD}"
PROJ="$SCRIPT_DIR"
RAW_ROOT="${CTI_RAW_DIR:-$ROOT/raw}"

usage() {
  cat <<'U' >&2
Usage:
  public_intel_query.sh threatfox <args...>   # → threatfox_query.sh
  public_intel_query.sh urlhaus <args...>     # → urlhaus_query.sh
  public_intel_query.sh urlscan <qtype> <value>
      qtype: domain | ip | url | hash | query
      value: indicator, or raw ES query string for 'query'
  public_intel_query.sh feodo [recommended|full]
  public_intel_query.sh otx <type> <indicator> [section]
      type: IPv4|domain|hostname|url|file
      section: general|passive_dns|malware|url_list (default general)
      Needs key file: ./.otx_apikey
      (or OTX_APIKEY_FILE). If missing: prints registration hint and exits 3.
U
  exit 2
}

[[ $# -ge 1 ]] || usage
SRC="$1"
shift || true

case "$SRC" in
  threatfox|tf)
    exec "$PROJ/threatfox_query.sh" "$@"
    ;;
  urlhaus|uh)
    exec "$PROJ/urlhaus_query.sh" "$@"
    ;;
  urlscan|us)
    QTYPE="${1:?qtype required}"
    VAL="${2:?value required}"
    shift 2 || true
    RAW_DIR="$RAW_ROOT/urlscan"
    mkdir -p "$RAW_DIR"
    TS="$(date +%Y%m%d_%H%M%S)"
    case "$QTYPE" in
      domain) Q="domain:${VAL}" ;;
      ip)     Q="ip:${VAL}" ;;
      url)    Q="page.url:\"${VAL}\"" ;;
      hash)   Q="hash:${VAL}" ;;
      query)  Q="$VAL" ;;
      *) echo "error: urlscan qtype must be domain|ip|url|hash|query" >&2; exit 2 ;;
    esac
    SAFE="$(printf '%s' "${QTYPE}_${VAL}" | tr -c 'A-Za-z0-9._-' '_' | head -c 80)"
    OUT="$RAW_DIR/search_${SAFE}_${TS}.json"
    # URL-encode query
    ENC="$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1]))' "$Q")"
    HTTP_CODE="$(
      curl -sS --max-time 45 \
        -o "$OUT" -w '%{http_code}' \
        "https://urlscan.io/api/v1/search/?q=${ENC}&size=10"
    )"
    echo "http_code=${HTTP_CODE} query=urlscan q=${Q} out=${OUT}" >&2
    if [[ "$HTTP_CODE" != "200" ]]; then
      HEAD="$(head -c 400 "$OUT" 2>/dev/null | tr '\n' ' ' || true)"
      echo "error: non-200 summary: ${HEAD}" >&2
      exit 1
    fi
    python3 - "$OUT" <<'PY' >&2
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding="utf-8", errors="replace") as f:
        obj = json.load(f)
except Exception as e:
    print(f"parse_error={e}")
    sys.exit(0)
total = obj.get("total")
results = obj.get("results") or []
print(f"total={total} results_returned={len(results)}")
if results:
    r0 = results[0]
    page = r0.get("page") or {}
    for k in ["domain", "ip", "url", "server", "asn", "country"]:
        if page.get(k):
            print(f"sample0.page.{k}={page[k]}")
    if r0.get("task", {}).get("time"):
        print(f"sample0.task.time={r0['task']['time']}")
    if r0.get("result"):
        print(f"sample0.result_url={r0['result']}")
PY
    echo "$OUT"
    ;;
  feodo)
    KIND="${1:-recommended}"
    RAW_DIR="$RAW_ROOT/feodo"
    mkdir -p "$RAW_DIR"
    TS="$(date +%Y%m%d_%H%M%S)"
    case "$KIND" in
      recommended|rec)
        URL="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
        OUT="$RAW_DIR/ipblocklist_recommended_${TS}.json"
        ;;
      full|aggressive)
        URL="https://feodotracker.abuse.ch/downloads/ipblocklist.json"
        OUT="$RAW_DIR/ipblocklist_full_${TS}.json"
        ;;
      *) echo "error: feodo kind must be recommended|full" >&2; exit 2 ;;
    esac
    HTTP_CODE="$(
      curl -sS --max-time 60 -o "$OUT" -w '%{http_code}' -L "$URL"
    )"
    echo "http_code=${HTTP_CODE} query=feodo kind=${KIND} out=${OUT}" >&2
    if [[ "$HTTP_CODE" != "200" ]]; then
      HEAD="$(head -c 400 "$OUT" 2>/dev/null | tr '\n' ' ' || true)"
      echo "error: non-200 summary: ${HEAD}" >&2
      # Note empty datasets status from Feodo site
      echo "note: Feodo Tracker datasets may be empty (check https://feodotracker.abuse.ch/blocklist/)" >&2
      exit 1
    fi
    python3 - "$OUT" <<'PY' >&2
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding="utf-8", errors="replace") as f:
        raw = f.read().strip()
    if not raw or raw in ("[]", "{}"):
        print("data_count=0 note=empty_dataset")
        sys.exit(0)
    obj = json.loads(raw)
except Exception as e:
    print(f"parse_or_empty={e}")
    # maybe CSV/plain
    print(f"raw_bytes={len(open(path,'rb').read())}")
    sys.exit(0)
if isinstance(obj, list):
    print(f"data_count={len(obj)}")
    if obj and isinstance(obj[0], dict):
        row = obj[0]
        for k in ["ip_address", "port", "status", "hostname", "as_number", "malware", "last_online", "first_seen"]:
            if k in row:
                print(f"sample0.{k}={row[k]}")
elif isinstance(obj, dict):
    print(f"keys={list(obj.keys())[:10]}")
else:
    print(f"type={type(obj).__name__}")
PY
    echo "$OUT"
    ;;
  otx)
    TYPE="${1:?type required}"
    IND="${2:?indicator required}"
    SECTION="${3:-general}"
    APIKEY_FILE="${OTX_APIKEY_FILE:-$ROOT/public_intel/.otx_apikey}"
    if [[ ! -f "$APIKEY_FILE" ]]; then
      cat >&2 <<'E'
error: OTX API key file missing.
Register free at https://otx.alienvault.com/ → Settings → API key
Save to ./.otx_apikey (chmod 600)
Web browse (no key): https://otx.alienvault.com/
API docs: https://otx.alienvault.com/api
E
      exit 3
    fi
    OTX_KEY="$(tr -d '[:space:]' < "$APIKEY_FILE")"
    set +x
    RAW_DIR="$RAW_ROOT/otx"
    mkdir -p "$RAW_DIR"
    TS="$(date +%Y%m%d_%H%M%S)"
    SAFE="$(printf '%s' "${TYPE}_${IND}_${SECTION}" | tr -c 'A-Za-z0-9._-' '_' | head -c 80)"
    OUT="$RAW_DIR/${SAFE}_${TS}.json"
    ENC_IND="$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$IND")"
    HTTP_CODE="$(
      curl -sS --max-time 60 \
        -o "$OUT" -w '%{http_code}' \
        -H "X-OTX-API-KEY: ${OTX_KEY}" \
        "https://otx.alienvault.com/api/v1/indicators/${TYPE}/${ENC_IND}/${SECTION}"
    )"
    OTX_KEY=''
    unset OTX_KEY
    echo "http_code=${HTTP_CODE} query=otx type=${TYPE} section=${SECTION} out=${OUT}" >&2
    if [[ "$HTTP_CODE" != "200" ]]; then
      HEAD="$(head -c 400 "$OUT" 2>/dev/null | tr '\n' ' ' || true)"
      echo "error: non-200 summary: ${HEAD}" >&2
      exit 1
    fi
    python3 - "$OUT" <<'PY' >&2
import json, sys
path = sys.argv[1]
try:
    with open(path, encoding="utf-8", errors="replace") as f:
        obj = json.load(f)
except Exception as e:
    print(f"parse_error={e}")
    sys.exit(0)
for k in ["indicator", "type", "pulse_info", "reputation", "asn", "country_name", "base_indicator"]:
    if k in obj and obj[k] is not None:
        v = obj[k]
        if isinstance(v, dict) and k == "pulse_info":
            print(f"pulse_count={v.get('count')}")
        elif isinstance(v, (list, dict)):
            v = json.dumps(v, ensure_ascii=False)[:120]
            print(f"{k}={v}")
        else:
            print(f"{k}={v}")
PY
    echo "$OUT"
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    echo "error: unknown source: $SRC" >&2
    usage
    ;;
esac
