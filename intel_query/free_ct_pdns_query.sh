#!/usr/bin/env bash
# Usage: free_ct_pdns_query.sh <domain> [outdir]
set -euo pipefail
dom=${1:?domain}
out=${2:-./raw/ct_pdns}
mkdir -p "$out/ctlogs" "$out/robtex"
safe=${dom//[^A-Za-z0-9._-]/_}
curl -sS --max-time 30 "https://api.ctlogs.dev/v1/domain/${dom}" -o "$out/ctlogs/${safe}.json"
sleep 3
curl -sS --max-time 30 "https://freeapi.robtex.com/pdns/forward/${dom}" -o "$out/robtex/${safe}.ndjson" || true
echo "wrote $out/ctlogs/${safe}.json and robtex/${safe}.ndjson"
