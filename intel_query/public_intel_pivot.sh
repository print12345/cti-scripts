#!/usr/bin/env bash
# public_intel_pivot.sh — associate hash/IOC across Bazaar / ThreatFox / URLhaus.
# Defensive CTI only. No sample download, no RE/disasm/debug.
# Reads keys via underlying scripts; never prints API keys.
#
# Usage:
#   public_intel_pivot.sh <md5|sha1|sha256|ip|domain|url>
#
# Raw copies under: public_intel/raw/pivot/
# Also uses malwarebazaar/raw and public_intel/raw/{threatfox,urlhaus}

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="${CTI_ROOT:-$PWD}"
PROJ="$SCRIPT_DIR"
PIVOT_RAW="${CTI_RAW_DIR:-$ROOT/raw}/pivot"
mkdir -p "$PIVOT_RAW"

usage() {
  cat <<'U' >&2
Usage: public_intel_pivot.sh <hash|ip|domain|url>
  Hash (32/40/64 hex) → Bazaar get_info + ThreatFox search_hash + URLhaus payload
  Else treated as IOC → ThreatFox search_ioc + URLhaus host|url
  Summarizes related hashes/tags/IOCs already present in API JSON (point-1 association).
  Does NOT reverse-engineer samples or recover unpublished C2.
U
  exit 2
}

[[ $# -ge 1 ]] || usage
INPUT="$1"
set +x
unset -v HISTFILE 2>/dev/null || true

TS="$(date +%Y%m%d_%H%M%S)"
SAFE="$(printf '%s' "$INPUT" | tr -c 'A-Za-z0-9._:-' '_' | head -c 96)"
SUMMARY_OUT="$PIVOT_RAW/summary_${SAFE}_${TS}.md"
MANIFEST="$PIVOT_RAW/manifest_${SAFE}_${TS}.txt"

is_hash() {
  local s="$1"
  [[ "$s" =~ ^[A-Fa-f0-9]{32}$ || "$s" =~ ^[A-Fa-f0-9]{40}$ || "$s" =~ ^[A-Fa-f0-9]{64}$ ]]
}

is_url() {
  [[ "$1" =~ ^https?:// ]]
}

is_ipv4() {
  [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]+)?$ ]]
}

echo "# public_intel_pivot summary" > "$SUMMARY_OUT"
echo "input=${INPUT}" >> "$SUMMARY_OUT"
echo "time_asia_shanghai=$(TZ=Asia/Shanghai date '+%Y-%m-%d %H:%M:%S %Z')" >> "$SUMMARY_OUT"
echo "note=no_sample_download_no_RE; point1_association_only_not_unpublished_C2_RE" >> "$SUMMARY_OUT"
echo "" >> "$SUMMARY_OUT"
: > "$MANIFEST"

run_capture() {
  # $1=label; rest=command — capture stdout path line, ignore non-zero
  local label="$1"; shift
  local outpath="" ec=0
  local tmp
  tmp="$(mktemp)"
  set +e
  "$@" >"$tmp" 2>"${tmp}.err"
  ec=$?
  set -e
  outpath="$(tail -n 1 "$tmp" 2>/dev/null || true)"
  if [[ -n "$outpath" && -f "$outpath" ]]; then
    echo "${label}|ok|${outpath}" >> "$MANIFEST"
    # soft-copy symlink or note path
    ln -sfn "$outpath" "$PIVOT_RAW/$(basename "$outpath")" 2>/dev/null || true
    echo "## ${label}: ok" >> "$SUMMARY_OUT"
    echo "raw=${outpath}" >> "$SUMMARY_OUT"
    if [[ -f "${tmp}.err" ]]; then
      grep -E '^(http_code|query_status|data_count|sample0\.|data\.|urls_count|md5_hash|sha256_hash|host|url|signature|file_type)=' "${tmp}.err" 2>/dev/null | head -40 >> "$SUMMARY_OUT" || true
    fi
  else
    echo "${label}|fail|ec=${ec}" >> "$MANIFEST"
    echo "## ${label}: fail ec=${ec}" >> "$SUMMARY_OUT"
    if [[ -f "${tmp}.err" ]]; then
      head -c 300 "${tmp}.err" | tr '\n' ' ' >> "$SUMMARY_OUT"
      echo "" >> "$SUMMARY_OUT"
    fi
  fi
  rm -f "$tmp" "${tmp}.err"
}

echo "=== public_intel_pivot input=${INPUT} ===" >&2

if is_hash "$INPUT"; then
  run_capture bazaar "$PROJ/malwarebazaar_query.sh" hash "$INPUT"
  run_capture threatfox "$PROJ/threatfox_query.sh" hash "$INPUT"
  run_capture urlhaus "$PROJ/urlhaus_query.sh" hash "$INPUT"
else
  run_capture threatfox "$PROJ/threatfox_query.sh" search "$INPUT"
  if is_url "$INPUT"; then
    run_capture urlhaus "$PROJ/urlhaus_query.sh" url "$INPUT"
  elif is_ipv4 "$INPUT"; then
    # URLhaus host API expects hostname; for bare IP try host anyway
    HOST_ONLY="${INPUT%%:*}"
    run_capture urlhaus "$PROJ/urlhaus_query.sh" host "$HOST_ONLY"
  else
    run_capture urlhaus "$PROJ/urlhaus_query.sh" host "$INPUT"
  fi
fi

# Collect network-shaped fields already present in API JSON (association only; not unpublished C2 via RE)
python3 - "$MANIFEST" "$SUMMARY_OUT" <<'PY'
import json, re, sys, os
manifest, summary = sys.argv[1], sys.argv[2]
paths = []
with open(manifest, encoding="utf-8") as f:
    for line in f:
        parts = line.strip().split("|")
        if len(parts) >= 3 and parts[1] == "ok" and os.path.isfile(parts[2]):
            paths.append(parts[2])

net = set()
hashes = set()
families = set()
tags = set()

url_re = re.compile(r'https?://[^\s"\'<>]+', re.I)
# loose domain/ip from known fields
ip_re = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)(?::\d{1,5})?\b')

def add_net(v):
    if v is None:
        return
    if isinstance(v, (list, tuple)):
        for x in v:
            add_net(x)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            lk = str(k).lower()
            if any(t in lk for t in ("c2", "c&c", "url", "domain", "host", "ip", "ioc", "server", "contact")):
                add_net(x)
        return
    s = str(v).strip()
    if not s or s.lower() in ("none", "null", "n/a"):
        return
    if url_re.match(s) or ip_re.fullmatch(s) or ( "." in s and " " not in s and len(s) < 256 and not s.startswith("{")):
        # skip pure hashes mistaken as domains
        if re.fullmatch(r"[A-Fa-f0-9]{32,64}", s):
            hashes.add(s.lower())
            return
        net.add(s[:300])

def walk_vendor(vi):
    if not isinstance(vi, dict):
        return
    for vendor, blob in vi.items():
        if not isinstance(blob, dict):
            continue
        for key in ("malware_config", "c2", "network", "domains", "ips", "urls", "iocs"):
            if key in blob:
                add_net(blob[key])
        # nested configs often list dicts with url/host
        mc = blob.get("malware_config")
        if isinstance(mc, list):
            for item in mc:
                add_net(item)
        for linkk in ("link", "report_link", "permalink"):
            if blob.get(linkk):
                # report links are references, not C2 — keep separately via tags note
                pass

for path in paths:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            obj = json.load(f)
    except Exception:
        continue
    data = obj.get("data", obj)
    rows = data if isinstance(data, list) else [data]
    for row in rows:
        if not isinstance(row, dict):
            continue
        for hk in ("sha256_hash", "sha1_hash", "md5_hash", "sha256", "md5"):
            if row.get(hk):
                hashes.add(str(row[hk]).lower())
        for fk in ("signature", "malware_printable", "malware", "threat"):
            if row.get(fk):
                families.add(str(row[fk]))
        tg = row.get("tags")
        if isinstance(tg, list):
            for t in tg:
                tags.add(str(t))
        elif isinstance(tg, str):
            tags.add(tg)
        # ThreatFox style
        if row.get("ioc"):
            add_net(row.get("ioc"))
        if row.get("ioc_type") in ("domain", "url", "ip:port", "ip"):
            add_net(row.get("ioc"))
        samples = row.get("malware_samples") or []
        if isinstance(samples, list):
            for s in samples:
                if isinstance(s, dict) and s.get("sha256_hash"):
                    hashes.add(str(s["sha256_hash"]).lower())
        # URLhaus top-level
        for uk in ("url", "host"):
            if row.get(uk):
                add_net(row[uk])
        urls = row.get("urls")
        if isinstance(urls, list):
            for u in urls[:50]:
                if isinstance(u, dict):
                    add_net(u.get("url"))
                    add_net(u.get("host"))
                else:
                    add_net(u)
        payloads = row.get("payloads")
        if isinstance(payloads, list):
            for p in payloads[:30]:
                if isinstance(p, dict):
                    for hk in ("sha256_hash", "md5_hash"):
                        if p.get(hk):
                            hashes.add(str(p[hk]).lower())
        if "vendor_intel" in row:
            walk_vendor(row["vendor_intel"])
        # also top-level obj for urlhaus
    if isinstance(obj, dict):
        for uk in ("url", "host"):
            if obj.get(uk):
                add_net(obj[uk])
        if obj.get("sha256_hash"):
            hashes.add(str(obj["sha256_hash"]).lower())
        if "vendor_intel" in obj:
            walk_vendor(obj["vendor_intel"])
        # nested data dict single
        if isinstance(data, dict) and "vendor_intel" in data:
            walk_vendor(data["vendor_intel"])

with open(summary, "a", encoding="utf-8") as out:
    out.write("\n## api_json_network_field_candidates (association only; NOT unpublished C2 from RE)\n")
    if net:
        for n in sorted(net)[:80]:
            out.write(f"- {n}\n")
    else:
        out.write("- (none in returned API fields)\n")
    out.write("\n## related_hashes\n")
    for h in sorted(hashes)[:40]:
        out.write(f"- {h}\n")
    out.write("\n## families_signatures\n")
    for f in sorted(families)[:40]:
        out.write(f"- {f}\n")
    out.write("\n## tags\n")
    for t in sorted(tags)[:60]:
        out.write(f"- {t}\n")
    out.write("\n## evidence_gate_reminder\n")
    out.write("- PIVOT needs ≥2 corroboration sources; China victim_geo required for CONFIRMED inbound.\n")
    out.write("- Sandbox dynamic C2 without inbound evidence → max HYPOTHESIS / PIVOT candidate.\n")

print("=== RELATED IOC SUMMARY (stdout) ===")
print(f"families={', '.join(sorted(families)[:15]) or '-'}")
print(f"tags={', '.join(sorted(tags)[:20]) or '-'}")
print(f"related_hashes_n={len(hashes)}")
print(f"api_json_net_field_n={len(net)}")
for n in sorted(net)[:25]:
    print(f"  net: {n}")
for h in sorted(hashes)[:10]:
    print(f"  hash: {h}")
print(f"summary_md={summary}")
print(f"manifest={manifest}")
PY

echo "$SUMMARY_OUT"
