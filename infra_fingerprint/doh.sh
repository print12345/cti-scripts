#!/usr/bin/env bash
# Multi-provider DNS-over-HTTPS (Cloudflare / Google / AliDNS) batch resolver.
# Defensive CTI passive lookup only.
#
# Usage:
#   doh.sh <domains_file> [outdir] [record_type] [rounds]
#
# Example:
#   doh.sh domains.txt ./doh_out A 1

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <domains_file> [outdir] [record_type] [rounds]" >&2
  exit 2
fi

DOMAINS_FILE="$1"
OUT_DIR="${2:-./doh_out}"
RTYPE="${3:-A}"
ROUNDS="${4:-1}"

if [[ ! -f "$DOMAINS_FILE" ]]; then
  echo "error: domains file not found: $DOMAINS_FILE" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

q() {
  local provider="$1" name="$2" out="$3" rtype="$4"
  case "$provider" in
    cf)  curl -sS --max-time 15 -H 'accept: application/dns-json' "https://cloudflare-dns.com/dns-query?name=${name}&type=${rtype}" -o "$out" || true ;;
    g)   curl -sS --max-time 15 "https://dns.google/resolve?name=${name}&type=${rtype}" -o "$out" || true ;;
    ali) curl -sS --max-time 15 "https://dns.alidns.com/resolve?name=${name}&type=${rtype}" -o "$out" || true ;;
  esac
}

date '+%F %T %Z' > "$OUT_DIR/start.txt"

for rnd in $(seq 1 "$ROUNDS"); do
  while IFS= read -r d; do
    d="$(echo "$d" | sed 's/#.*//' | xargs)"
    [[ -n "$d" ]] || continue
    safe="${d//[^A-Za-z0-9._-]/_}"
    for s in cf g ali; do
      q "$s" "$d" "$OUT_DIR/r${rnd}_${safe}_${RTYPE}_${s}.json" "$RTYPE" &
    done
  done < "$DOMAINS_FILE"
  wait
  [[ "$rnd" -lt "$ROUNDS" ]] && sleep 2
done

date '+%F %T %Z' > "$OUT_DIR/end.txt"
echo "Done. Output in: $OUT_DIR"
