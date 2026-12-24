#!/usr/bin/env python3
"""Defensive ThreatBook reputation cross-check for UAT-6275 alive IOCs. Read-only."""
from __future__ import annotations

import csv
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

BASE = Path(os.environ.get("THREATBOOK_OUT_DIR", "./threatbook_out"))
RAW = BASE / "raw"
RAW.mkdir(parents=True, exist_ok=True)
APIKEY = os.environ.get("THREATBOOK_APIKEY", "").strip()
if not APIKEY:
    _kf = Path(os.environ.get("THREATBOOK_APIKEY_FILE", str(BASE / ".apikey")))
    if not _kf.is_file():
        raise SystemExit("Set THREATBOOK_APIKEY env var or provide THREATBOOK_APIKEY_FILE")
    APIKEY = _kf.read_text().strip()
SLEEP = 0.35
STOP_ON_QUOTA = True

QUOTA_MARKERS = (
    "额度",
    "quota",
    "insufficient",
    "超过",
    "用尽",
    "余额不足",
    "API次数不足",
    "超出访问次数",
)

WEAK_DOMAINS = [
    "agtop.ru",
    "chrony-sync.com",
    "corehost.ddns.net",
    "netbird.foreverpeace.ru",
    "firsovfrontend.ru",
]

LOG_PATH = BASE / "queries_run.tsv"
FINDINGS_PATH = BASE / "findings.tsv"


def safe_name(s: str) -> str:
    return s.replace("/", "_").replace(":", "_").replace("?", "_")


def http_get(url: str) -> tuple[int, dict | str]:
    req = urllib.request.Request(url, headers={"User-Agent": "UAT6275-defensive-CTI/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            code = resp.getcode()
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        code = e.code
    except Exception as e:
        return 0, {"_error": str(e)}
    try:
        return code, json.loads(body)
    except json.JSONDecodeError:
        return code, body


def is_quota(payload) -> bool:
    if not isinstance(payload, dict):
        return False
    rc = payload.get("response_code")
    msg = str(payload.get("verbose_msg") or "")
    if rc in (-4, 4, 402, -402):
        return True
    low = msg.lower()
    for m in QUOTA_MARKERS:
        if m.lower() in low or m in msg:
            return True
    return False


def tags_from(obj: dict) -> str:
    tags = []
    for tc in obj.get("tags_classes") or []:
        if isinstance(tc, dict):
            tags.extend(tc.get("tags") or [])
            if tc.get("tags_type"):
                tags.append(f"type:{tc['tags_type']}")
        elif isinstance(tc, str):
            tags.append(tc)
    # intelligences intel_types
    intel = obj.get("intelligences") or {}
    for bucket in intel.values() if isinstance(intel, dict) else []:
        if not isinstance(bucket, list):
            continue
        for item in bucket:
            if not isinstance(item, dict):
                continue
            tags.extend(item.get("intel_types") or [])
            tags.extend(item.get("intel_tags") or [])
    # dedupe preserve order
    seen = set()
    out = []
    for t in tags:
        if t and t not in seen:
            seen.add(t)
            out.append(str(t))
    return "|".join(out)


def judgments_str(obj: dict) -> str:
    j = obj.get("judgments") or []
    if isinstance(j, list):
        return "|".join(str(x) for x in j)
    return str(j)


def evidence_ip(rec: dict) -> str:
    parts = []
    if rec.get("severity"):
        parts.append(f"severity={rec['severity']}")
    if rec.get("scene"):
        parts.append(f"scene={rec['scene']}")
    if rec.get("is_malicious") is not None:
        parts.append(f"is_malicious={rec['is_malicious']}")
    j = judgments_str(rec)
    if j:
        parts.append(f"judgments={j}")
    t = tags_from(rec)
    if t:
        parts.append(f"tags={t}")
    if rec.get("update_time"):
        parts.append(f"update={rec['update_time']}")
    if rec.get("permalink"):
        parts.append(f"permalink={rec['permalink']}")
    return "; ".join(parts)


def evidence_domain_dns(rec: dict) -> str:
    parts = []
    if rec.get("severity"):
        parts.append(f"severity={rec['severity']}")
    if rec.get("is_malicious") is not None:
        parts.append(f"is_malicious={rec['is_malicious']}")
    j = judgments_str(rec)
    if j:
        parts.append(f"judgments={j}")
    t = tags_from(rec)
    if t:
        parts.append(f"tags={t}")
    if rec.get("permalink"):
        parts.append(f"permalink={rec['permalink']}")
    return "; ".join(parts)


def evidence_domain_query(rec: dict) -> str:
    parts = []
    j = judgments_str(rec)
    if j:
        parts.append(f"judgments={j}")
    samples = rec.get("samples") or []
    if samples:
        s0 = samples[0]
        parts.append(
            f"sample={s0.get('malware_type')}/{s0.get('malware_family')}/{s0.get('threat_level')} "
            f"sha256={str(s0.get('sha256') or '')[:16]}… ratio={s0.get('ratio')}"
        )
        if len(samples) > 1:
            parts.append(f"samples_n={len(samples)}")
    intel_types = []
    intel = rec.get("intelligences") or {}
    for bucket in intel.values() if isinstance(intel, dict) else []:
        if isinstance(bucket, list):
            for item in bucket:
                if isinstance(item, dict):
                    intel_types.extend(item.get("intel_types") or [])
    if intel_types:
        parts.append("intel=" + "|".join(sorted(set(intel_types))))
    cur_ips = rec.get("cur_ips") or []
    if cur_ips:
        ips = ",".join(x.get("ip", "") for x in cur_ips if isinstance(x, dict))
        parts.append(f"cur_ips={ips}")
    if rec.get("permalink"):
        parts.append(f"permalink={rec['permalink']}")
    return "; ".join(parts)


def row_template(**kwargs):
    fields = [
        "grade_or_severity",
        "type",
        "value",
        "threatbook_severity",
        "judgments",
        "tags",
        "confidence",
        "is_malicious_hint",
        "asn_or_isp",
        "country",
        "evidence_summary",
        "api_endpoint",
    ]
    return {k: kwargs.get(k, "") for k in fields}


def query_ip(ip: str, grade: str) -> tuple[dict, bool]:
    """Returns (finding_row, stop)."""
    endpoint = "v3/scene/ip_reputation"
    qs = urllib.parse.urlencode({"apikey": APIKEY, "resource": ip, "lang": "zh"})
    url = f"https://api.threatbook.cn/{endpoint}?{qs}"
    http_code, payload = http_get(url)
    raw_path = RAW / f"ip_{safe_name(ip)}_ip_reputation.json"
    raw_path.write_text(
        json.dumps(payload if isinstance(payload, dict) else {"raw": payload}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    log_query("ip", ip, endpoint, http_code, payload)

    if is_quota(payload if isinstance(payload, dict) else {}):
        return (
            row_template(
                grade_or_severity=grade,
                type="ip",
                value=ip,
                threatbook_severity="QUOTA_STOP",
                evidence_summary=str((payload or {}).get("verbose_msg")),
                api_endpoint=endpoint,
            ),
            True,
        )

    if not isinstance(payload, dict) or payload.get("response_code") != 0:
        # one retry with ip/query
        time.sleep(SLEEP)
        endpoint2 = "v3/ip/query"
        qs2 = urllib.parse.urlencode({"apikey": APIKEY, "resource": ip, "lang": "zh"})
        url2 = f"https://api.threatbook.cn/{endpoint2}?{qs2}"
        http_code2, payload2 = http_get(url2)
        raw_path2 = RAW / f"ip_{safe_name(ip)}_ip_query.json"
        raw_path2.write_text(
            json.dumps(payload2 if isinstance(payload2, dict) else {"raw": payload2}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        log_query("ip", ip, endpoint2, http_code2, payload2)
        if is_quota(payload2 if isinstance(payload2, dict) else {}):
            return (
                row_template(
                    grade_or_severity=grade,
                    type="ip",
                    value=ip,
                    threatbook_severity="QUOTA_STOP",
                    evidence_summary=str((payload2 or {}).get("verbose_msg")),
                    api_endpoint=endpoint2,
                ),
                True,
            )
        if not isinstance(payload2, dict) or payload2.get("response_code") != 0:
            return (
                row_template(
                    grade_or_severity=grade,
                    type="ip",
                    value=ip,
                    threatbook_severity="ERROR",
                    evidence_summary=f"primary={getattr(payload,'get',lambda*_:None)('verbose_msg') if isinstance(payload,dict) else payload}; fallback={payload2.get('verbose_msg') if isinstance(payload2,dict) else payload2}",
                    api_endpoint=f"{endpoint}|{endpoint2}",
                ),
                False,
            )
        payload = payload2
        endpoint = endpoint2

    data = payload.get("data") or {}
    # ip_reputation: data[ip]; ip/query may nest similarly
    rec = data.get(ip) if isinstance(data, dict) else None
    if rec is None and isinstance(data, dict) and len(data) == 1:
        rec = next(iter(data.values()))
    if not isinstance(rec, dict):
        rec = {}

    basic = rec.get("basic") or {}
    loc = basic.get("location") or {}
    asn = rec.get("asn") or {}
    asn_or_isp = ""
    if asn.get("info") or asn.get("number"):
        asn_or_isp = f"AS{asn.get('number','')}/{asn.get('info','')}".strip("/")
    if basic.get("carrier"):
        asn_or_isp = (asn_or_isp + f"/{basic['carrier']}") if asn_or_isp else basic["carrier"]

    return (
        row_template(
            grade_or_severity=grade,
            type="ip",
            value=ip,
            threatbook_severity=str(rec.get("severity") or ""),
            judgments=judgments_str(rec),
            tags=tags_from(rec),
            confidence=str(rec.get("confidence_level") or ""),
            is_malicious_hint=str(rec.get("is_malicious") if rec.get("is_malicious") is not None else ""),
            asn_or_isp=asn_or_isp,
            country=str(loc.get("country") or loc.get("country_code") or ""),
            evidence_summary=evidence_ip(rec),
            api_endpoint=endpoint,
        ),
        False,
    )


def query_domain(domain: str, grade: str) -> tuple[dict, bool]:
    endpoint = "v3/scene/dns"
    qs = urllib.parse.urlencode({"apikey": APIKEY, "resource": domain, "lang": "zh"})
    url = f"https://api.threatbook.cn/{endpoint}?{qs}"
    http_code, payload = http_get(url)
    raw_path = RAW / f"domain_{safe_name(domain)}_scene_dns.json"
    raw_path.write_text(
        json.dumps(payload if isinstance(payload, dict) else {"raw": payload}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    log_query("domain", domain, endpoint, http_code, payload)

    used = endpoint
    rec = {}
    enrich_parts = []

    if is_quota(payload if isinstance(payload, dict) else {}):
        return (
            row_template(
                grade_or_severity=grade,
                type="domain",
                value=domain,
                threatbook_severity="QUOTA_STOP",
                evidence_summary=str((payload or {}).get("verbose_msg")),
                api_endpoint=endpoint,
            ),
            True,
        )

    ok = isinstance(payload, dict) and payload.get("response_code") == 0
    if ok:
        data = payload.get("data") or {}
        domains = data.get("domains") if isinstance(data, dict) else None
        if isinstance(domains, dict):
            rec = domains.get(domain) or (next(iter(domains.values())) if domains else {})
        elif isinstance(data, dict) and domain in data:
            rec = data[domain]
        else:
            rec = {}
    else:
        # fallback once: domain/query
        time.sleep(SLEEP)
        endpoint2 = "v3/domain/query"
        qs2 = urllib.parse.urlencode({"apikey": APIKEY, "resource": domain, "lang": "zh"})
        url2 = f"https://api.threatbook.cn/{endpoint2}?{qs2}"
        http_code2, payload2 = http_get(url2)
        raw_path2 = RAW / f"domain_{safe_name(domain)}_domain_query.json"
        raw_path2.write_text(
            json.dumps(payload2 if isinstance(payload2, dict) else {"raw": payload2}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        log_query("domain", domain, endpoint2, http_code2, payload2)
        used = f"{endpoint}|{endpoint2}"
        if is_quota(payload2 if isinstance(payload2, dict) else {}):
            return (
                row_template(
                    grade_or_severity=grade,
                    type="domain",
                    value=domain,
                    threatbook_severity="QUOTA_STOP",
                    evidence_summary=str((payload2 or {}).get("verbose_msg")),
                    api_endpoint=used,
                ),
                True,
            )
        if not isinstance(payload2, dict) or payload2.get("response_code") != 0:
            return (
                row_template(
                    grade_or_severity=grade,
                    type="domain",
                    value=domain,
                    threatbook_severity="ERROR",
                    evidence_summary=f"scene/dns fail: {payload.get('verbose_msg') if isinstance(payload,dict) else payload}; domain/query: {payload2.get('verbose_msg') if isinstance(payload2,dict) else payload2}",
                    api_endpoint=used,
                ),
                False,
            )
        data2 = payload2.get("data") or {}
        rec = data2.get(domain) if isinstance(data2, dict) else {}
        if not isinstance(rec, dict):
            rec = {}
        # domain/query has no severity field — derive hint from judgments/samples
        sev = ""
        mal = ""
        if any(x in (rec.get("judgments") or []) for x in ("远控", "恶意软件", "钓鱼", "僵尸网络", "漏洞利用")):
            sev = "高"
            mal = "True"
        elif rec.get("samples"):
            tl = (rec["samples"][0] or {}).get("threat_level")
            if tl == "malicious":
                sev = "高"
                mal = "True"
        asn_or_isp = ""
        country = ""
        cur_ips = rec.get("cur_ips") or []
        if cur_ips and isinstance(cur_ips[0], dict):
            asn_or_isp = cur_ips[0].get("carrier") or ""
            country = (cur_ips[0].get("location") or {}).get("country") or ""
        return (
            row_template(
                grade_or_severity=grade,
                type="domain",
                value=domain,
                threatbook_severity=sev,
                judgments=judgments_str(rec),
                tags=tags_from(rec),
                confidence="",
                is_malicious_hint=mal,
                asn_or_isp=asn_or_isp,
                country=country,
                evidence_summary=evidence_domain_query(rec),
                api_endpoint=used,
            ),
            False,
        )

    # Optional enrich with domain/query for seed domains only (richer samples/intel)
    # To save quota: only enrich if scene/dns says malicious or severity 高/危急
    sev = str(rec.get("severity") or "")
    mal = rec.get("is_malicious")
    if grade.startswith("CONFIRMED") and (mal is True or sev in ("高", "危急", "严重")):
        time.sleep(SLEEP)
        endpoint2 = "v3/domain/query"
        qs2 = urllib.parse.urlencode({"apikey": APIKEY, "resource": domain, "lang": "zh"})
        url2 = f"https://api.threatbook.cn/{endpoint2}?{qs2}"
        http_code2, payload2 = http_get(url2)
        raw_path2 = RAW / f"domain_{safe_name(domain)}_domain_query.json"
        raw_path2.write_text(
            json.dumps(payload2 if isinstance(payload2, dict) else {"raw": payload2}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        log_query("domain", domain, endpoint2, http_code2, payload2)
        used = f"{endpoint}+{endpoint2}"
        if is_quota(payload2 if isinstance(payload2, dict) else {}):
            # keep dns result but stop further
            row = row_template(
                grade_or_severity=grade,
                type="domain",
                value=domain,
                threatbook_severity=sev,
                judgments=judgments_str(rec),
                tags=tags_from(rec),
                confidence=str(rec.get("confidence_level") or ""),
                is_malicious_hint=str(mal if mal is not None else ""),
                evidence_summary=evidence_domain_dns(rec) + "; ENRICH_QUOTA_STOP",
                api_endpoint=used,
            )
            return row, True
        if isinstance(payload2, dict) and payload2.get("response_code") == 0:
            data2 = payload2.get("data") or {}
            rec2 = data2.get(domain) if isinstance(data2, dict) else {}
            if isinstance(rec2, dict):
                enrich_parts.append(evidence_domain_query(rec2))
                # merge tags/judgments
                extra_j = judgments_str(rec2)
                extra_t = tags_from(rec2)
                asn_or_isp = ""
                country = ""
                cur_ips = rec2.get("cur_ips") or []
                if cur_ips and isinstance(cur_ips[0], dict):
                    asn_or_isp = cur_ips[0].get("carrier") or ""
                    country = (cur_ips[0].get("location") or {}).get("country") or ""
                merged_j = judgments_str(rec)
                if extra_j:
                    parts = [x for x in merged_j.split("|") if x] + [x for x in extra_j.split("|") if x]
                    merged_j = "|".join(dict.fromkeys(parts))
                merged_t = tags_from(rec)
                if extra_t:
                    parts = [x for x in merged_t.split("|") if x] + [x for x in extra_t.split("|") if x]
                    merged_t = "|".join(dict.fromkeys(parts))
                ev = evidence_domain_dns(rec)
                if enrich_parts:
                    ev = ev + " | enrich: " + " | ".join(enrich_parts)
                return (
                    row_template(
                        grade_or_severity=grade,
                        type="domain",
                        value=domain,
                        threatbook_severity=sev,
                        judgments=merged_j,
                        tags=merged_t,
                        confidence=str(rec.get("confidence_level") or ""),
                        is_malicious_hint=str(mal if mal is not None else ""),
                        asn_or_isp=asn_or_isp,
                        country=country,
                        evidence_summary=ev,
                        api_endpoint=used,
                    ),
                    False,
                )

    return (
        row_template(
            grade_or_severity=grade,
            type="domain",
            value=domain,
            threatbook_severity=sev,
            judgments=judgments_str(rec),
            tags=tags_from(rec),
            confidence=str(rec.get("confidence_level") or ""),
            is_malicious_hint=str(mal if mal is not None else ""),
            asn_or_isp="",
            country="",
            evidence_summary=evidence_domain_dns(rec),
            api_endpoint=used,
        ),
        False,
    )


_log_rows: list[dict] = []


def log_query(typ: str, value: str, endpoint: str, http_code: int, payload):
    rc = payload.get("response_code") if isinstance(payload, dict) else ""
    msg = payload.get("verbose_msg") if isinstance(payload, dict) else str(payload)[:80]
    _log_rows.append(
        {
            "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "type": typ,
            "value": value,
            "endpoint": endpoint,
            "http_code": http_code,
            "response_code": rc,
            "verbose_msg": msg,
        }
    )
    print(f"[{typ}] {value} via {endpoint} http={http_code} rc={rc} msg={msg}", flush=True)


def load_alive():
    path = Path(os.environ.get("THREATBOOK_IOC_TSV", str(BASE / "alive_iocs.tsv")))
    ips, domains = [], []
    with path.open(encoding="utf-8") as f:
        r = csv.DictReader(f, delimiter="\t")
        for row in r:
            if row["type"] == "ip":
                ips.append(row["value"].strip())
            elif row["type"] == "domain":
                domains.append(row["value"].strip())
    return ips, domains


def main():
    ips, domains = load_alive()
    print(f"Loaded {len(ips)} IPs, {len(domains)} domains; weak sample={len(WEAK_DOMAINS)}", flush=True)
    findings = []
    stopped = False

    for ip in ips:
        if stopped:
            findings.append(
                row_template(
                    grade_or_severity="CONFIRMED_SEED",
                    type="ip",
                    value=ip,
                    threatbook_severity="SKIPPED_QUOTA",
                    api_endpoint="",
                )
            )
            continue
        row, stop = query_ip(ip, "CONFIRMED_SEED")
        findings.append(row)
        if stop and STOP_ON_QUOTA:
            stopped = True
            print("QUOTA STOP after IP", ip, flush=True)
        time.sleep(SLEEP)

    for dom in domains:
        if stopped:
            findings.append(
                row_template(
                    grade_or_severity="CONFIRMED_SEED",
                    type="domain",
                    value=dom,
                    threatbook_severity="SKIPPED_QUOTA",
                    api_endpoint="",
                )
            )
            continue
        row, stop = query_domain(dom, "CONFIRMED_SEED")
        findings.append(row)
        if stop and STOP_ON_QUOTA:
            stopped = True
            print("QUOTA STOP after domain", dom, flush=True)
        time.sleep(SLEEP)

    for dom in WEAK_DOMAINS:
        if stopped:
            findings.append(
                row_template(
                    grade_or_severity="HYPOTHESIS_WEAK",
                    type="domain",
                    value=dom,
                    threatbook_severity="SKIPPED_QUOTA",
                    api_endpoint="",
                )
            )
            continue
        row, stop = query_domain(dom, "HYPOTHESIS_WEAK")
        findings.append(row)
        if stop and STOP_ON_QUOTA:
            stopped = True
            print("QUOTA STOP after weak", dom, flush=True)
        time.sleep(SLEEP)

    fields = list(findings[0].keys()) if findings else []
    with FINDINGS_PATH.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(findings)

    with LOG_PATH.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(
            f,
            fieldnames=["ts", "type", "value", "endpoint", "http_code", "response_code", "verbose_msg"],
            delimiter="\t",
            lineterminator="\n",
        )
        w.writeheader()
        w.writerows(_log_rows)

    print(f"Wrote {FINDINGS_PATH} rows={len(findings)}; log={len(_log_rows)}; stopped={stopped}", flush=True)
    # never echo apikey
    assert APIKEY not in FINDINGS_PATH.read_text(encoding="utf-8")
    return 0 if not stopped else 2


if __name__ == "__main__":
    sys.exit(main())
