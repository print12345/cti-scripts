#!/usr/bin/env bash
# public_intel_batch_neighbors.sh — metadata-layer neighbor hunt for one sha256.
# Same first_seen window / delivery / reporter / file_type / imphash / tlsh (when API provides).
# Lists candidates that do NOT match watch_orgs tags. No sample download, no RE.
#
# Usage:
#   public_intel_batch_neighbors.sh <sha256>
# Env:
#   NEIGHBOR_DAYS     day window around first_seen (default 7)
#   WATCH_ORGS_FILE   default public_intel/watch_orgs.txt
#   SIG_LIMIT         get_siginfo limit (default 100)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${CTI_ROOT:-$PWD}"
PROJ="$SCRIPT_DIR"
NRAW="${CTI_RAW_DIR:-$ROOT/raw}/neighbors"
WATCH_ORGS_FILE="${WATCH_ORGS_FILE:-$ROOT/watch_orgs.txt}"
NEIGHBOR_DAYS="${NEIGHBOR_DAYS:-7}"
SIG_LIMIT="${SIG_LIMIT:-100}"
mkdir -p "$NRAW"

usage() { echo "Usage: public_intel_batch_neighbors.sh <sha256>" >&2; exit 2; }
[[ $# -ge 1 ]] || usage
HASH="$1"
if ! [[ "$HASH" =~ ^[A-Fa-f0-9]{64}$ ]]; then
  echo "error: expect sha256 (64 hex)" >&2
  exit 2
fi
set +x
unset -v HISTFILE 2>/dev/null || true

TS="$(date +%Y%m%d_%H%M%S)"
tmp="$(mktemp)"
set +e
"$PROJ/malwarebazaar_query.sh" hash "$HASH" >"$tmp" 2>"${tmp}.err"
ec=$?
set -e
SEED_JSON="$(tail -n 1 "$tmp" 2>/dev/null || true)"
if [[ $ec -ne 0 || -z "$SEED_JSON" || ! -f "$SEED_JSON" ]]; then
  echo "error: get_info failed for seed hash ec=${ec}" >&2
  head -c 400 "${tmp}.err" 2>/dev/null | tr '\n' ' ' >&2 || true
  echo >&2
  rm -f "$tmp" "${tmp}.err"
  exit 1
fi
ln -sfn "$SEED_JSON" "$NRAW/$(basename "$SEED_JSON")" 2>/dev/null || true

# Extract signature / tags for follow-up queries
META="$(python3 - "$SEED_JSON" <<'PY'
import json,sys
with open(sys.argv[1],encoding="utf-8",errors="replace") as f:
    obj=json.load(f)
d=obj.get("data",obj)
if isinstance(d,list):
    d=d[0] if d else {}
if not isinstance(d,dict):
    d={}
sig=d.get("signature") or ""
tags=d.get("tags") or []
if isinstance(tags,list):
    tag0=str(tags[0]) if tags else ""
else:
    tag0=str(tags)
print(sig.replace("\n"," "))
print(tag0.replace("\n"," "))
print(d.get("first_seen") or "")
print(d.get("delivery_method") or "")
print(d.get("reporter") or "")
print(d.get("file_type") or "")
print(d.get("imphash") or "")
print(d.get("tlsh") or "")
print(d.get("sha256_hash") or "")
PY
)"

SIG="$(printf '%s' "$META" | sed -n '1p')"
TAG0="$(printf '%s' "$META" | sed -n '2p')"

SIG_JSON=""
TAG_JSON=""
if [[ -n "$SIG" && "$SIG" != "None" && "$SIG" != "null" ]]; then
  stmp="$(mktemp)"
  set +e
  "$PROJ/malwarebazaar_query.sh" sig "$SIG" "$SIG_LIMIT" >"$stmp" 2>"${stmp}.err"
  sec=$?
  set -e
  SIG_JSON="$(tail -n 1 "$stmp" 2>/dev/null || true)"
  [[ -n "$SIG_JSON" && -f "$SIG_JSON" ]] && ln -sfn "$SIG_JSON" "$NRAW/$(basename "$SIG_JSON")" 2>/dev/null || true
  rm -f "$stmp" "${stmp}.err"
fi
if [[ -n "$TAG0" && "$TAG0" != "None" ]]; then
  ttmp="$(mktemp)"
  set +e
  "$PROJ/malwarebazaar_query.sh" tag "$TAG0" "$SIG_LIMIT" >"$ttmp" 2>"${ttmp}.err"
  tec=$?
  set -e
  TAG_JSON="$(tail -n 1 "$ttmp" 2>/dev/null || true)"
  [[ -n "$TAG_JSON" && -f "$TAG_JSON" ]] && ln -sfn "$TAG_JSON" "$NRAW/$(basename "$TAG_JSON")" 2>/dev/null || true
  rm -f "$ttmp" "${ttmp}.err"
fi

OUT_MD="$NRAW/neighbors_${HASH}_${TS}.md"
python3 - "$SEED_JSON" "${SIG_JSON:-}" "${TAG_JSON:-}" "$WATCH_ORGS_FILE" "$NEIGHBOR_DAYS" "$OUT_MD" "$HASH" <<'PY'
import json, sys, os, re
from datetime import datetime, timedelta

seed_path, sig_path, tag_path, watch_path, days_s, out_md, seed_hash = sys.argv[1:8]
days = int(days_s)

keywords = []
if os.path.isfile(watch_path):
    with open(watch_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line=line.strip()
            if line and not line.startswith("#"):
                keywords.append(line.lower())

def load(path):
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return json.load(f)
    except Exception:
        return None

def rows_of(obj):
    if not obj: return []
    d = obj.get("data", obj)
    if isinstance(d, list): return [x for x in d if isinstance(x, dict)]
    if isinstance(d, dict): return [d]
    return []

def parse_fs(s):
    if not s: return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(str(s)[:19].replace("T"," "), "%Y-%m-%d %H:%M:%S" if len(str(s))>=19 else "%Y-%m-%d")
        except Exception:
            continue
    try:
        return datetime.strptime(str(s)[:10], "%Y-%m-%d")
    except Exception:
        return None

def has_watch(row):
    blob = " ".join([
        str(row.get("signature") or ""),
        " ".join(str(t) for t in (row.get("tags") or [] if isinstance(row.get("tags"), list) else [row.get("tags")])),
    ]).lower()
    return any(k in blob for k in keywords if k)

seed = rows_of(load(seed_path))
seed_row = seed[0] if seed else {}
seed_fs = parse_fs(seed_row.get("first_seen"))
seed_delivery = seed_row.get("delivery_method")
seed_reporter = seed_row.get("reporter")
seed_ft = seed_row.get("file_type")
seed_imp = seed_row.get("imphash")
seed_tlsh = seed_row.get("tlsh")
seed_sha = (seed_row.get("sha256_hash") or seed_hash).lower()

candidates = {}
for path in (sig_path, tag_path):
    for row in rows_of(load(path)):
        h = (row.get("sha256_hash") or "").lower()
        if not h or h == seed_sha:
            continue
        candidates[h] = row

scored = []
for h, row in candidates.items():
    reasons = []
    fs = parse_fs(row.get("first_seen"))
    if seed_fs and fs and abs((fs - seed_fs).days) <= days:
        reasons.append(f"first_seen_within_{days}d")
    if seed_delivery and row.get("delivery_method") and str(row.get("delivery_method")) == str(seed_delivery) and str(seed_delivery).lower() not in ("none", "null", ""):
        reasons.append("same_delivery")
    if seed_reporter and row.get("reporter") and str(row.get("reporter")) == str(seed_reporter):
        reasons.append("same_reporter")
    if seed_ft and row.get("file_type") and str(row.get("file_type")) == str(seed_ft):
        reasons.append("same_file_type")
    if seed_imp and row.get("imphash") and str(row.get("imphash")) == str(seed_imp):
        reasons.append("same_imphash")
    if seed_tlsh and row.get("tlsh") and str(row.get("tlsh")) == str(seed_tlsh):
        reasons.append("same_tlsh")
    # always include signature-pool neighbors but prefer multi-reason
    if not reasons:
        if (seed_row.get("signature") and row.get("signature") and str(row.get("signature")) == str(seed_row.get("signature"))):
            reasons.append("same_signature_only")
        else:
            continue
    watched = has_watch(row)
    scored.append({
        "sha256": h,
        "signature": row.get("signature"),
        "tags": row.get("tags"),
        "first_seen": row.get("first_seen"),
        "delivery_method": row.get("delivery_method"),
        "reporter": row.get("reporter"),
        "file_type": row.get("file_type"),
        "imphash": row.get("imphash"),
        "reasons": reasons,
        "has_watch_tag": watched,
    })

# Prefer unmarked
unmarked = [x for x in scored if not x["has_watch_tag"]]
marked = [x for x in scored if x["has_watch_tag"]]
unmarked.sort(key=lambda x: (-len(x["reasons"]), str(x.get("first_seen") or "")))
marked.sort(key=lambda x: (-len(x["reasons"]), str(x.get("first_seen") or "")))

lines = []
lines.append("# batch neighbors (metadata only)")
lines.append(f"seed_sha256={seed_sha}")
lines.append(f"seed_signature={seed_row.get('signature')}")
lines.append(f"seed_first_seen={seed_row.get('first_seen')}")
lines.append(f"seed_delivery={seed_delivery}")
lines.append(f"seed_reporter={seed_reporter}")
lines.append(f"seed_file_type={seed_ft}")
lines.append(f"seed_imphash={seed_imp}")
lines.append(f"neighbor_days={days}")
lines.append(f"candidates_total={len(scored)} unmarked={len(unmarked)} already_watch_tagged={len(marked)}")
lines.append("")
lines.append("Hard limits: no sample download, no RE. PIVOT needs ≥2 sources.")
lines.append("")
lines.append("## unmarked candidates (no watch_orgs keyword in signature/tags)")
print(f"NEIGHBORS seed={seed_sha} unmarked={len(unmarked)} watch_tagged={len(marked)}")
for i, x in enumerate(unmarked[:40], 1):
    lines.append(f"### {i}")
    for k in ("sha256","signature","tags","first_seen","delivery_method","reporter","file_type","imphash","reasons"):
        lines.append(f"- {k}: {x.get(k)}")
    lines.append("")
    print(f"  unmarked[{i}] {x['sha256']} reasons={','.join(x['reasons'])} sig={x.get('signature')}")

lines.append("## already watch-tagged (for contrast, truncated)")
for i, x in enumerate(marked[:15], 1):
    lines.append(f"- {x['sha256']} sig={x.get('signature')} tags={x.get('tags')} reasons={x.get('reasons')}")

with open(out_md, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print(f"neighbors_md={out_md}")
PY

rm -f "$tmp" "${tmp}.err"
echo "$OUT_MD"
