#!/usr/bin/env bash
# UAT-6275 defensive daily monitor: DoH A for seeds + openssl cert for msm
# No exploits. Safe for cron. Asia/Shanghai local times in logs.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SEEDS="${SEEDS_FILE:-${ROOT}/seeds_domains.txt}"
MSM_META="${CERT_META_JSON:-${ROOT}/cert_expected.json}"
STATE_DIR="${ROOT}/state"
LOG_DIR="${ROOT}/logs"
OUT_DIR="${ROOT}/out"
TS="$(date +%Y%m%d_%H%M%S)"
DAY="$(date +%Y-%m-%d)"
ZONE_LABEL="Asia/Shanghai"

mkdir -p "$STATE_DIR" "$LOG_DIR" "$OUT_DIR"
LOG="${LOG_DIR}/daily_${DAY}.log"
DOH_TSV="${OUT_DIR}/doh_${TS}.tsv"
MSM_TXT="${OUT_DIR}/msm_cert_${TS}.txt"
ALERT="${OUT_DIR}/alerts_${TS}.txt"
SUMMARY="${OUT_DIR}/summary_${TS}.txt"

: > "$ALERT"
{
  echo "=== UAT-6275 daily_check start ${TS} (${ZONE_LABEL}) ==="
  echo "host=$(hostname) cwd=$ROOT"
} | tee -a "$LOG"

echo -e "domain\tA_cf\tA_google\tchanged\tprev_A" > "$DOH_TSV"

doh_a() {
  local url="$1" name="$2"
  curl -sS --max-time 20 -H 'accept: application/dns-json' "${url}?name=${name}&type=A" 2>/dev/null \
    | python3 -c "import sys,json;d=json.load(sys.stdin);print(','.join(sorted({a['data'] for a in (d.get('Answer') or []) if a.get('type')==1})) or 'NODATA')" 2>/dev/null \
    || echo "ERR"
}

while IFS= read -r line || [[ -n "$line" ]]; do
  [[ -z "$line" || "$line" =~ ^# ]] && continue
  d="$line"
  cf=$(doh_a "https://1.1.1.1/dns-query" "$d")
  # fallback CF path
  if [[ "$cf" == "ERR" || "$cf" == "NODATA" ]]; then
    cf2=$(doh_a "https://cloudflare-dns.com/dns-query" "$d")
    [[ "$cf2" != "ERR" ]] && cf="$cf2"
  fi
  gg=$(doh_a "https://dns.google/resolve" "$d")
  prev_file="${STATE_DIR}/doh_${d//\//_}.txt"
  prev="NONE"
  changed="no"
  if [[ -f "$prev_file" ]]; then
    prev=$(cat "$prev_file")
    # compare using CF preferred, else google
    cur="$cf"
    [[ "$cur" == "ERR" || "$cur" == "NODATA" ]] && cur="$gg"
    if [[ "$prev" != "$cur" ]]; then
      changed="YES"
      echo "ALERT DoH_CHANGE domain=$d prev=$prev now=$cur (cf=$cf gg=$gg)" | tee -a "$ALERT" "$LOG"
    fi
  fi
  # update state with stable preference: prefer non-ERR CF
  store="$cf"
  [[ "$store" == "ERR" ]] && store="$gg"
  echo "$store" > "$prev_file"
  echo -e "${d}\t${cf}\t${gg}\t${changed}\t${prev}" >> "$DOH_TSV"
  echo "DoH $d cf=$cf gg=$gg changed=$changed" | tee -a "$LOG"
done < "$SEEDS"

# --- msm live cert via openssl (SNI) ---
MSM_DOMAIN="${CERT_WATCH_DOMAIN:-example.com}"
MSM_IP="$(python3 -c "import json;print(json.load(open('$MSM_META'))['expected_ip'])")"
{
  echo "=== openssl s_client ${MSM_DOMAIN} @ ${MSM_IP}:443 ==="
  echo | timeout 20 openssl s_client -connect "${MSM_IP}:443" -servername "${MSM_DOMAIN}" 2>/dev/null \
    | openssl x509 -noout -dates -subject -issuer -serial -ext subjectAltName 2>&1 || echo "OPENSSL_FAIL"
} | tee "$MSM_TXT" | tee -a "$LOG"

python3 - "$MSM_TXT" "$MSM_META" "$ALERT" "$STATE_DIR" <<'PY'
import sys, re, json, os
txt = open(sys.argv[1]).read()
meta = json.load(open(sys.argv[2]))
alert_path, state_dir = sys.argv[3], sys.argv[4]

def grab(pat):
    m = re.search(pat, txt, re.I | re.M)
    return m.group(1).strip() if m else ""

serial = grab(r"^serial\s*=\s*(.+)$").lower().replace(":", "")
subject = grab(r"^subject\s*=\s*(.+)$")
issuer = grab(r"^issuer\s*=\s*(.+)$")
nb = grab(r"^notBefore\s*=\s*(.+)$")
na = grab(r"^notAfter\s*=\s*(.+)$")
exp_serial = meta["expected_serial_hex"].lower()

state = {
    "serial": serial,
    "subject": subject,
    "issuer": issuer,
    "notBefore": nb,
    "notAfter": na,
}
open(os.path.join(state_dir, "msm_cert_last.json"), "w").write(json.dumps(state, indent=2) + "\n")

alerts = []
if "OPENSSL_FAIL" in txt or not serial:
    alerts.append("ALERT MSM_CERT_FETCH_FAIL")
else:
    if serial != exp_serial:
        alerts.append(f"ALERT MSM_SERIAL_CHANGE expected={exp_serial} now={serial}")
    if meta["domain"] not in subject and meta["domain"] not in txt:
        alerts.append(f"ALERT MSM_SUBJECT_UNEXPECTED subject={subject}")
    if "Let's Encrypt" not in issuer and "YR2" not in issuer:
        alerts.append(f"ALERT MSM_ISSUER_UNEXPECTED issuer={issuer}")

# optional: warn if notAfter within 14 days
import datetime
try:
    # OpenSSL date like: Oct 15 12:45:39 2026 GMT
    na_dt = datetime.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
    days = (na_dt - datetime.datetime.now(datetime.timezone.utc)).days
    if days <= 14:
        alerts.append(f"ALERT MSM_CERT_EXPIRING_SOON days_left={days} notAfter={na}")
except Exception:
    pass

with open(alert_path, "a") as f:
    for a in alerts:
        f.write(a + "\n")
        print(a)
PY

# --- optional CT check for msm (api.ctlogs.dev + certspotter exact) ---
CT_OUT="${OUT_DIR}/ct_msm_${TS}.json"
{
  echo "{"
  echo "  \"api_ctlogs\": $(curl -sS --max-time 25 "https://api.ctlogs.dev/v1/domain/${MSM_DOMAIN}" || echo '{}'),"
  echo "  \"certspotter\": $(curl -sS --max-time 25 "https://api.certspotter.com/v1/issuances?domain=${MSM_DOMAIN}&include_subdomains=false&expand=dns_names&expand=issuer" || echo '[]')"
  echo "}"
} > "$CT_OUT" 2>/dev/null || echo '{"error":"ct_fetch_fail"}' > "$CT_OUT"

python3 - "$CT_OUT" "$MSM_META" "$ALERT" <<'PY'
import sys,json
try:
  data=json.load(open(sys.argv[1]))
except Exception as e:
  open(sys.argv[3],"a").write(f"ALERT CT_PARSE_FAIL {e}\n"); sys.exit(0)
meta=json.load(open(sys.argv[2]))
exp=meta["expected_serial_hex"].lower()
serials=set()
rows=(data.get("api_ctlogs") or {}).get("rows") or []
for r in rows:
  s=(r.get("serial_hex") or "").lower()
  if s: serials.add(s)
for r in (data.get("certspotter") or []):
  # certspotter may not include serial; skip compare if absent
  pass
if rows:
  if exp not in serials:
    msg=f"ALERT CT_NEW_OR_CHANGED_SERIAL expected={exp} seen={','.join(sorted(serials)) or 'NONE'}"
    open(sys.argv[3],"a").write(msg+"\n"); print(msg)
  extras=serials - {exp}
  if extras:
    msg=f"ALERT CT_EXTRA_SERIALS {','.join(sorted(extras))}"
    open(sys.argv[3],"a").write(msg+"\n"); print(msg)
else:
  # empty CT window is informational, not necessarily alert (API flaky / window)
  print("CT: no rows from api.ctlogs (informational)")
PY

{
  echo "=== summary ==="
  echo "doh_tsv=$DOH_TSV"
  echo "msm_txt=$MSM_TXT"
  echo "ct_json=$CT_OUT"
  echo "alerts_file=$ALERT"
  if [[ -s "$ALERT" ]]; then
    echo "ALERT_COUNT=$(wc -l < "$ALERT")"
    cat "$ALERT"
  else
    echo "ALERT_COUNT=0 (no changes detected)"
  fi
  echo "=== end ${TS} ==="
} | tee "$SUMMARY" | tee -a "$LOG"

# keep last symlink
ln -sfn "$(basename "$DOH_TSV")" "${OUT_DIR}/doh_latest.tsv"
ln -sfn "$(basename "$MSM_TXT")" "${OUT_DIR}/msm_cert_latest.txt"
ln -sfn "$(basename "$ALERT")" "${OUT_DIR}/alerts_latest.txt"
ln -sfn "$(basename "$SUMMARY")" "${OUT_DIR}/summary_latest.txt"
ln -sfn "$(basename "$LOG")" "${LOG_DIR}/latest.log"

exit 0
