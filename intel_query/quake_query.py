#!/usr/bin/env python3
"""Quake API read-only search helper. Never prints token."""
import json, sys, os, hashlib, time, urllib.request, urllib.error
from pathlib import Path

BASE = Path(os.environ.get("QUAKE_OUT_DIR", "./quake_out"))
RAW = BASE / "raw"
RAW.mkdir(parents=True, exist_ok=True)
TOKEN = os.environ.get("QUAKE_TOKEN", "").strip()
if not TOKEN:
    _tf = Path(os.environ.get("QUAKE_TOKEN_FILE", str(BASE / ".token")))
    if not _tf.is_file():
        raise SystemExit("Set QUAKE_TOKEN env var or provide QUAKE_TOKEN_FILE")
    TOKEN = _tf.read_text().strip()
URL = "https://quake.360.net/api/v3/search/quake_service"
LOG = BASE / "queries_run.tsv"

def slug(q: str) -> str:
    h = hashlib.sha1(q.encode()).hexdigest()[:10]
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in q)[:80]
    return f"{safe}_{h}"

def search(query: str, size: int = 5, start: int = 0, ignore_cache: bool = False):
    body = json.dumps({
        "query": query,
        "start": start,
        "size": size,
        "ignore_cache": ignore_cache,
    }).encode()
    req = urllib.request.Request(
        URL, data=body, method="POST",
        headers={
            "X-QuakeToken": TOKEN,
            "Content-Type": "application/json",
            "User-Agent": "CTI-defensive-research/1.0",
        },
    )
    http_code = 0
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            http_code = resp.status
            data = resp.read()
    except urllib.error.HTTPError as e:
        http_code = e.code
        data = e.read()
        if http_code in (401, 402, 429):
            out = RAW / f"FAIL_{http_code}_{slug(query)}.json"
            out.write_bytes(data)
            # append log
            if not LOG.exists():
                LOG.write_text("query\thttp_code\ttotal\treturned\tcredit_note\n")
            with LOG.open("a") as f:
                f.write(f"{query}\t{http_code}\t\t\tSTOPPED_FATAL\n")
            print(f"FATAL http={http_code} query={query!r}", file=sys.stderr)
            sys.exit(2)
    except Exception as e:
        print(f"ERR {e}", file=sys.stderr)
        sys.exit(1)

    fname = RAW / f"{slug(query)}_s{start}_n{size}.json"
    fname.write_bytes(data)
    try:
        obj = json.loads(data)
    except Exception:
        obj = {}
    code = obj.get("code")
    meta = obj.get("meta", {}) if isinstance(obj.get("meta"), dict) else {}
    # Quake returns data as list or dict with data key
    payload = obj.get("data")
    if isinstance(payload, list):
        returned = len(payload)
        total = meta.get("pagination", {}).get("total") or obj.get("meta", {}).get("total") or returned
        # sometimes total at top
        if "total" in (obj.get("meta") or {}):
            total = obj["meta"]["total"]
        # common pattern: meta.pagination.total
        pag = (obj.get("meta") or {}).get("pagination") or {}
        if "total" in pag:
            total = pag["total"]
    elif isinstance(payload, dict):
        returned = len(payload.get("data") or payload.get("service") or [])
        total = payload.get("total", returned)
    else:
        returned = 0
        total = 0
    # try alternate total locations
    if total == 0 and isinstance(obj.get("meta"), dict):
        total = obj["meta"].get("total", total)
    credit_note = f"api_code={code}"
    if not LOG.exists():
        LOG.write_text("query\thttp_code\ttotal\treturned\tcredit_note\n")
    with LOG.open("a") as f:
        f.write(f"{query}\t{http_code}\t{total}\t{returned}\t{credit_note}\n")
    print(json.dumps({
        "query": query, "http_code": http_code, "api_code": code,
        "total": total, "returned": returned, "file": str(fname),
        "message": obj.get("message"),
    }, ensure_ascii=False))
    return obj

if __name__ == "__main__":
    q = sys.argv[1]
    size = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    start = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    search(q, size=size, start=start)
