#!/usr/bin/env bash
# public_intel_watch_recent.sh — scan Bazaar recent + ThreatFox recent vs watch_orgs.txt
# Defensive CTI only. Quiet exit 0 if no hits. Never prints API keys.
#
# Env:
#   TF_DAYS           ThreatFox window 1-7 (default 1)
#   WATCH_ORGS_FILE   default: public_intel/watch_orgs.txt
#   ALERT_DIR         default: public_intel/alerts

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${CTI_ROOT:-$PWD}"
PROJ="$SCRIPT_DIR"
WATCH_ORGS_FILE="${WATCH_ORGS_FILE:-$ROOT/watch_orgs.txt}"
ALERT_DIR="${ALERT_DIR:-$ROOT/alerts}"
WATCH_RAW="${CTI_RAW_DIR:-$ROOT/raw}/watch"
TF_DAYS="${TF_DAYS:-1}"
mkdir -p "$ALERT_DIR" "$WATCH_RAW"

set +x
unset -v HISTFILE 2>/dev/null || true

if [[ ! -f "$WATCH_ORGS_FILE" ]]; then
  echo "error: watch orgs file missing: $WATCH_ORGS_FILE" >&2
  exit 1
fi

if ! [[ "$TF_DAYS" =~ ^[1-7]$ ]]; then
  echo "error: TF_DAYS must be 1-7" >&2
  exit 2
fi

TS="$(date +%Y%m%d_%H%M%S)"
MB_OUT=""
TF_OUT=""

mb_tmp="$(mktemp)"; tf_tmp="$(mktemp)"
set +e
"$PROJ/malwarebazaar_query.sh" recent 100 >"$mb_tmp" 2>"${mb_tmp}.err"
mb_ec=$?
"$PROJ/threatfox_query.sh" recent "$TF_DAYS" >"$tf_tmp" 2>"${tf_tmp}.err"
tf_ec=$?
set -e

MB_OUT="$(tail -n 1 "$mb_tmp" 2>/dev/null || true)"
TF_OUT="$(tail -n 1 "$tf_tmp" 2>/dev/null || true)"

# retain err snippets for alert context
[[ -n "$MB_OUT" && -f "$MB_OUT" ]] && ln -sfn "$MB_OUT" "$WATCH_RAW/$(basename "$MB_OUT")" 2>/dev/null || true
[[ -n "$TF_OUT" && -f "$TF_OUT" ]] && ln -sfn "$TF_OUT" "$WATCH_RAW/$(basename "$TF_OUT")" 2>/dev/null || true

ALERT_STAMP="$(TZ=Asia/Shanghai date '+%Y%m%d_%H%M')"
ALERT_FILE="$ALERT_DIR/${ALERT_STAMP}.md"

python3 - "$WATCH_ORGS_FILE" "${MB_OUT:-}" "${TF_OUT:-}" "$ALERT_FILE" "$mb_ec" "$tf_ec" <<'PY'
import json, sys, os, re
from datetime import datetime

watch_path, mb_path, tf_path, alert_path, mb_ec, tf_ec = sys.argv[1:7]
mb_ec, tf_ec = int(mb_ec), int(tf_ec)

keywords = []
with open(watch_path, encoding="utf-8", errors="replace") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        keywords.append(line)

kw_lower = [(k, k.lower()) for k in keywords]

def match_text(*parts):
    blob = " ".join(str(p) for p in parts if p is not None).lower()
    hits = []
    for orig, low in kw_lower:
        if low and low in blob:
            hits.append(orig)
    return hits

hits = []  # list of dicts

def load_json(path):
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except Exception:
        return None

mb = load_json(mb_path)
if isinstance(mb, dict):
    data = mb.get("data") or []
    if isinstance(data, dict):
        data = [data]
    if isinstance(data, list):
        for row in data:
            if not isinstance(row, dict):
                continue
            sig = row.get("signature") or ""
            tags = row.get("tags") or []
            tag_s = " ".join(str(t) for t in tags) if isinstance(tags, list) else str(tags)
            m = match_text(sig, tag_s, row.get("file_type"), row.get("reporter"))
            if m:
                hits.append({
                    "source": "malwarebazaar",
                    "matched": m,
                    "sha256": row.get("sha256_hash"),
                    "signature": sig,
                    "tags": tags,
                    "first_seen": row.get("first_seen"),
                    "file_type": row.get("file_type"),
                    "reporter": row.get("reporter"),
                })

tf = load_json(tf_path)
if isinstance(tf, dict):
    data = tf.get("data") or []
    if isinstance(data, dict):
        data = [data]
    if isinstance(data, list):
        for row in data:
            if not isinstance(row, dict):
                continue
            mal = row.get("malware_printable") or row.get("malware") or ""
            tags = row.get("tags") or []
            tag_s = " ".join(str(t) for t in tags) if isinstance(tags, list) else str(tags)
            m = match_text(mal, tag_s, row.get("threat_type"), row.get("ioc"))
            if m:
                hits.append({
                    "source": "threatfox",
                    "matched": m,
                    "ioc": row.get("ioc"),
                    "ioc_type": row.get("ioc_type"),
                    "malware": mal,
                    "tags": tags,
                    "confidence": row.get("confidence_level"),
                    "first_seen": row.get("first_seen"),
                    "id": row.get("id"),
                })

# Dedup key
seen = set()
uniq = []
for h in hits:
    key = (h.get("source"), h.get("sha256") or h.get("ioc"), tuple(h.get("matched") or []))
    if key in seen:
        continue
    seen.add(key)
    uniq.append(h)

if not uniq:
    # quiet success
    sys.exit(0)

# Write alert + stdout summary
lines = []
lines.append("# public_intel watch_recent alert")
lines.append(f"time_asia_shanghai={datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}")
lines.append(f"watch_orgs={watch_path}")
lines.append(f"malwarebazaar_ec={mb_ec} path={mb_path or '-'}")
lines.append(f"threatfox_ec={tf_ec} path={tf_path or '-'}")
lines.append(f"hit_count={len(uniq)}")
lines.append("")
lines.append("口径：命中≠入站中国 CONFIRMED；须过 EVIDENCE_GATE。不下样本、不做逆向。")
lines.append("")

print(f"WATCH_HIT count={len(uniq)}")
for i, h in enumerate(uniq[:50], 1):
    lines.append(f"## hit {i}")
    for k, v in h.items():
        lines.append(f"- {k}: {v}")
    lines.append("")
    # stdout compact
    if h["source"] == "malwarebazaar":
        print(f"  [{i}] bazaar sha256={h.get('sha256')} sig={h.get('signature')} matched={h.get('matched')}")
    else:
        print(f"  [{i}] threatfox ioc={h.get('ioc')} malware={h.get('malware')} matched={h.get('matched')}")

os.makedirs(os.path.dirname(alert_path), exist_ok=True)
with open(alert_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print(f"alert_file={alert_path}")
sys.exit(0)
PY
ec=$?

rm -f "$mb_tmp" "${mb_tmp}.err" "$tf_tmp" "${tf_tmp}.err"
exit "$ec"
