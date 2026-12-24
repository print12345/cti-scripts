#!/usr/bin/env bash
# UAT-6275 defensive retest 2026-10-26 — DoH + light HTTP HEAD only. No exploits/payloads.
set -euo pipefail
BASE="${CTI_BASE_DIR:-$PWD}"
OUT="${RETEST_OUT_DIR:-$BASE/retest_out}"
mkdir -p "$OUT"
TS="$(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "START $TS" | tee "$OUT/run.log"

# --- seed domains: monitor seeds + alive domains + live_domains ---
DOMAINS_FILE="$OUT/seed_domains.txt"
{
  grep -v '^#' "$BASE/monitor/seeds_domains.txt" | grep -v '^$' || true
  awk -F'\t' '$1=="domain"{print $2}' "$BASE/alive_iocs_extracted.tsv"
  awk '{print $1}' "$BASE/live_domains.txt"
} | sort -u > "$DOMAINS_FILE"
echo "domains=$(wc -l < "$DOMAINS_FILE")" | tee -a "$OUT/run.log"

doh_a() {
  local url="$1" name="$2"
  curl -sS --max-time 15 -H 'accept: application/dns-json' "${url}?name=${name}&type=A" 2>/dev/null \
    | python3 -c "
import sys,json
try:
 d=json.load(sys.stdin)
 Status=d.get('Status',0)
 answers=[a['data'] for a in (d.get('Answer') or []) if a.get('type')==1]
 if Status==3:
  print('NXDOMAIN')
 elif not answers:
  print('NO_ANSWER')
 else:
  print(','.join(sorted(set(answers))))
except Exception:
 print('ERR')
" 2>/dev/null || echo "ERR"
}

echo -e "domain\tstatus\tA_records\tA_cf\tA_google\tbaseline_A\tchanged" > "$OUT/dns_results.tsv"

# baseline map from live_domains.txt + dns_results.tsv (RESOLVES only preferred)
python3 - <<'PY'
import os
base=os.environ.get("CTI_BASE_DIR", os.getcwd())
out=os.environ.get("RETEST_OUT_DIR", os.path.join(base, "retest_out"))
bm={}
# older full dns
for line in open(f"{base}/dns_results.tsv"):
    p=line.rstrip("\n").split("\t")
    if len(p)>=3 and p[0]:
        bm[p[0]]=p[2] if p[1]=="RESOLVES" else (p[2] if p[2] else p[1])
# live_domains overrides
for line in open(f"{base}/live_domains.txt"):
    p=line.rstrip("\n").split("\t")
    if len(p)>=2: bm[p[0]]=p[1]
# alive domain evidence
import re
for line in open(f"{base}/alive_iocs_extracted.tsv"):
    p=line.rstrip("\n").split("\t")
    if p[0]=="domain":
        m=re.search(r"DNS[→>]([0-9.]+)|A=([0-9.]+)", p[2])
        if m: bm[p[1]]=m.group(1) or m.group(2)
open(f"{out}/baseline_A.map","w").write("\n".join(f"{k}\t{v}" for k,v in sorted(bm.items()))+"\n")
print(f"baseline_map={len(bm)}")
PY

while IFS= read -r d || [[ -n "$d" ]]; do
  [[ -z "$d" ]] && continue
  cf=$(doh_a "https://cloudflare-dns.com/dns-query" "$d")
  if [[ "$cf" == "ERR" ]]; then
    cf=$(doh_a "https://1.1.1.1/dns-query" "$d")
  fi
  gg=$(doh_a "https://dns.google/resolve" "$d")
  # prefer google if cf err
  cur="$cf"
  [[ "$cur" == "ERR" ]] && cur="$gg"
  # classify
  status="RESOLVES"
  a_out="$cur"
  if [[ "$cur" == "NXDOMAIN" || "$gg" == "NXDOMAIN" ]]; then
    # if either says NXDOMAIN and other empty-ish
    if [[ "$cur" == "NXDOMAIN" || ( "$gg" == "NXDOMAIN" && ( "$cf" == "NO_ANSWER" || "$cf" == "ERR" || "$cf" == "NXDOMAIN" ) ) ]]; then
      status="NXDOMAIN"; a_out=""
    fi
  fi
  if [[ "$cur" == "NO_ANSWER" || "$cur" == "ERR" ]]; then
    if [[ "$gg" == "NXDOMAIN" ]]; then status="NXDOMAIN"; a_out=""
    elif [[ "$gg" == "NO_ANSWER" || "$gg" == "ERR" ]]; then status="NO_ANSWER"; a_out=""
    else cur="$gg"; a_out="$gg"; status="RESOLVES"
    fi
  fi
  # parked
  if [[ "$a_out" == "0.0.0.0" || "$a_out" == *"0.0.0.0"* ]]; then
    status="PARKED"; a_out="0.0.0.0"
  fi
  # if still RESOLVES but looks like keyword
  if [[ "$a_out" == "NXDOMAIN" ]]; then status="NXDOMAIN"; a_out=""; fi
  if [[ "$a_out" == "NO_ANSWER" || "$a_out" == "ERR" ]]; then status="NO_ANSWER"; a_out=""; fi

  base_a=$(awk -F'\t' -v d="$d" '$1==d{print $2; exit}' "$OUT/baseline_A.map" || true)
  [[ -z "$base_a" ]] && base_a="NONE"
  changed="no"
  if [[ "$status" == "RESOLVES" ]]; then
    if [[ "$base_a" != "NONE" && "$base_a" != "$a_out" && "$base_a" != "PARKED" && "$base_a" != "NO_ANSWER" && "$base_a" != "NXDOMAIN" ]]; then
      # compare sets
      if [[ "$base_a" != "$a_out" ]]; then changed="YES_REPOINT"; fi
    fi
  elif [[ "$base_a" != "NONE" && "$base_a" != "PARKED" && "$base_a" != "NO_ANSWER" && "$base_a" != "NXDOMAIN" && "$base_a" =~ ^[0-9] ]]; then
    changed="YES_DROPPED"
  fi
  echo -e "${d}\t${status}\t${a_out}\t${cf}\t${gg}\t${base_a}\t${changed}" >> "$OUT/dns_results.tsv"
  echo "DNS $d status=$status A=$a_out base=$base_a changed=$changed" | tee -a "$OUT/run.log"
done < "$DOMAINS_FILE"

# --- IP list: alive 22 + priority shortlist + newly resolved ---
IP_FILE="$OUT/seed_ips.txt"
{
  awk -F'\t' '$1=="ip"{print $2}' "$BASE/alive_iocs_extracted.tsv"
  grep -v '^#' "$BASE/priority_ip_shortlist.txt" | awk '{print $2}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
  # new resolves from dns
  awk -F'\t' 'NR>1 && $2=="RESOLVES"{split($3,a,","); for(i in a) if(a[i]!="") print a[i]}' "$OUT/dns_results.tsv"
  # also 178.236.22.8 from microsoft-update-manager baseline
  echo "178.236.22.8"
  echo "46.101.172.27"
  echo "37.113.72.176"
  echo "62.113.66.137"
} | sort -u > "$IP_FILE"
echo "ips=$(wc -l < "$IP_FILE")" | tee -a "$OUT/run.log"

echo -e "ip\thttp_code\thttps_code\thttp_server\thttps_server\tpingora_false_pos\tverdict\tnotes" > "$OUT/ip_http_results.tsv"

check_ip() {
  local ip="$1"
  local http_h https_h http_code https_code http_srv https_srv notes="" pingora="no" verdict="DOWN"
  http_h=$(curl -sI --max-time 3 --connect-timeout 3 "http://${ip}/" 2>/dev/null || true)
  https_h=$(curl -skI --max-time 3 --connect-timeout 3 "https://${ip}/" 2>/dev/null || true)
  http_code=$(printf '%s' "$http_h" | awk 'BEGIN{c="000"} NR==1 && $0 ~ /^HTTP/{c=$2} END{print c}')
  https_code=$(printf '%s' "$https_h" | awk 'BEGIN{c="000"} NR==1 && $0 ~ /^HTTP/{c=$2} END{print c}')
  http_srv=$(printf '%s' "$http_h" | awk -F': ' 'BEGIN{IGNORECASE=1} /^Server:/{print $2; exit}' | tr -d '\r')
  https_srv=$(printf '%s' "$https_h" | awk -F': ' 'BEGIN{IGNORECASE=1} /^Server:/{print $2; exit}' | tr -d '\r')
  # Pingora + 502 false positive (egress proxy)
  if echo "$http_srv$https_srv" | grep -qi 'Pingora'; then
    if [[ "$http_code" == "502" || "$https_code" == "502" ]]; then
      pingora="yes"
      notes="Pingora+502 egress FP"
    fi
  fi
  if [[ "$pingora" == "yes" ]]; then
    verdict="FALSE_POS_PINGORA"
  elif [[ "$http_code" != "000" || "$https_code" != "000" ]]; then
    verdict="HTTP_ALIVE"
  else
    verdict="NO_HTTP"
  fi
  # sanitize tabs
  http_srv=${http_srv//$'\t'/ }
  https_srv=${https_srv//$'\t'/ }
  notes=${notes//$'\t'/ }
  echo -e "${ip}\t${http_code}\t${https_code}\t${http_srv}\t${https_srv}\t${pingora}\t${verdict}\t${notes}"
}

while IFS= read -r ip || [[ -n "$ip" ]]; do
  [[ -z "$ip" ]] && continue
  row=$(check_ip "$ip")
  echo "$row" >> "$OUT/ip_http_results.tsv"
  echo "HTTP $row" | tee -a "$OUT/run.log"
done < "$IP_FILE"

# optional light TCP connect on historical ports for key hosts (connectivity only)
echo -e "ip\tport\tstate" > "$OUT/port_probe.tsv"
for pair in \
  "198.51.100.10:80" "198.51.100.10:443" \
  "178.236.22.2:22" "178.236.22.8:22" "178.236.22.2:80" \
  "64.227.130.177:22" "64.227.130.177:80" \
  "46.101.172.27:22" "46.101.172.27:80" \
  "37.113.72.176:22" "37.113.72.176:80" \
  "104.248.17.222:80" "104.248.17.222:443" "104.248.17.222:8081" \
  "154.205.145.179:80" "154.205.145.179:8000" \
  "178.128.40.89:80" "178.128.40.89:8989"
 do
  ip="${pair%%:*}"; port="${pair##*:}"
  if timeout 2 bash -c "echo >/dev/tcp/${ip}/${port}" 2>/dev/null; then
    state="open"
  else
    state="closed_or_filtered"
  fi
  echo -e "${ip}\t${port}\t${state}" >> "$OUT/port_probe.tsv"
  echo "PORT $ip:$port $state" | tee -a "$OUT/run.log"
done

echo "END $(date '+%Y-%m-%d %H:%M:%S %Z')" | tee -a "$OUT/run.log"
