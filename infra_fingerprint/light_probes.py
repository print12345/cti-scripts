#!/usr/bin/env python3
"""Light defensive TCP/HTTP/TLS probes for UAT-6275 daily retest. No exploits."""
from __future__ import annotations

import hashlib
import http.client
import os
import json
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from urllib.request import Request, urlopen

# Load probe targets from JSON config (PROBES_CONFIG) or fall back to RFC 5737 placeholders.
# Config JSON format: {"ips": ["198.51.100.10"], "hosts": {"198.51.100.10": ["", "example.com"]}, "tls": [["198.51.100.10", "example.com"]]}
_cfg_path = os.environ.get("PROBES_CONFIG", "")
if _cfg_path and Path(_cfg_path).is_file():
    _cfg = json.loads(Path(_cfg_path).read_text(encoding="utf-8"))
    IPS = _cfg.get("ips", [])
    HOSTS = _cfg.get("hosts", {})
    TLS = [tuple(x) for x in _cfg.get("tls", [])]
else:
    IPS = ["198.51.100.10"]
    HOSTS = {"198.51.100.10": ["", "example.com"]}
    TLS = [("198.51.100.10", "example.com")]
PORTS = (80, 443, 22)
UA = "UAT6275-defensive-monitor/1.0"


def tcp_connect(ip: str, port: int, timeout: float = 5.0) -> tuple[str, int]:
    t0 = time.monotonic()
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        res = "open"
    except socket.timeout:
        res = "timeout"
    except OSError as e:
        res = "closed_or_unreach:%s" % (e.errno or e)
    finally:
        s.close()
    ms = int((time.monotonic() - t0) * 1000)
    return res, ms


def http_probe(ip: str, host: str, out: Path, tag: str) -> dict:
    hdr_path = out / ("http_%s.hdr" % tag)
    body_path = out / ("http_%s.body" % tag)
    code = server = location = lm = ""
    body = b""
    note = ""
    try:
        conn = http.client.HTTPConnection(ip, 80, timeout=20)
        headers = {"User-Agent": UA, "Connection": "close"}
        if host:
            headers["Host"] = host
        conn.request("GET", "/", headers=headers)
        resp = conn.getresponse()
        code = str(resp.status)
        raw_hdr = resp.getheaders()
        def_h = {k.lower(): v for k, v in raw_hdr}
        server = def_h.get("server", "")
        location = def_h.get("location", "")
        lm = def_h.get("last-modified", "")
        body = resp.read(1_000_000)
        hdr_text = "HTTP %s\n" % resp.status + "\n".join("%s: %s" % (k, v) for k, v in raw_hdr) + "\n"
        hdr_path.write_text(hdr_text, encoding="utf-8")
        conn.close()
    except Exception as e:
        name = type(e).__name__
        msg = str(e)
        note = "%s:%s" % (name, e)
        if "timed out" in msg.lower() or name in {"TimeoutError", "socket.timeout", "timeout"}:
            note = "HTTP_TIMEOUT"
        hdr_path.write_text(note + "\n", encoding="utf-8")
        try:
            conn.close()
        except Exception:
            pass
    body_path.write_bytes(body)
    digest = hashlib.sha256(body).hexdigest() if body else "EMPTY"
    if server and "pingora" in server.lower():
        note = (note + "; " if note else "") + "PINGORA_EGRESS_FP"
    return {
        "ip": ip,
        "host": host,
        "http_code": code,
        "server": server,
        "location": location,
        "last_modified": lm,
        "sha256": digest,
        "note": note,
    }


def tls_probe(ip: str, sni: str, timeout: float = 12.0) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                cert = tls.getpeercert(binary_form=True)
                if not cert:
                    return "TLS_FAIL no peer cert"
                p = subprocess.run(
                    ["openssl", "x509", "-noout", "-dates", "-subject", "-issuer", "-serial"],
                    input=ssl.DER_cert_to_PEM_cert(cert),
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                return (p.stdout or p.stderr or "").replace("\n", " ").strip() or "TLS_OK"
    except Exception as e:
        return "TLS_FAIL %s:%s" % (type(e).__name__, e)


def doh_a(name: str) -> str:
    url = "https://1.1.1.1/dns-query?" + urllib.parse.urlencode({"name": name, "type": "A"})
    req = Request(url, headers={"accept": "application/dns-json"})
    try:
        with urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode())
        addrs = sorted({a["data"] for a in data.get("Answer") or [] if a.get("type") == 1})
        return ",".join(addrs) or "NODATA"
    except Exception as e:
        return "ERR:%s" % e


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    port_rows = ["ip\tport\tresult\tms"]
    for ip in IPS:
        for port in PORTS:
            res, ms = tcp_connect(ip, port)
            port_rows.append("%s\t%s\t%s\t%s" % (ip, port, res, ms))
    (out / "ports.tsv").write_text("\n".join(port_rows) + "\n", encoding="utf-8")
    http_rows = ["ip\thost\thttp_code\tserver\tlocation\tlast_modified\tsha256\tnote"]
    for ip in IPS:
        for host in HOSTS.get(ip, [""]):
            tag = ip + ("_host_%s" % host if host else "")
            row = http_probe(ip, host, out, tag)
            http_rows.append(
                "\t".join(row[k] for k in ("ip", "host", "http_code", "server", "location", "last_modified", "sha256", "note"))
            )
    (out / "http_hashes.tsv").write_text("\n".join(http_rows) + "\n", encoding="utf-8")
    ex_ip = doh_a("example.com").split(",")[0]
    tls_lines = ["example.com_A=%s" % ex_ip]
    if ex_ip and ex_ip not in {"NODATA", ""} and not ex_ip.startswith("ERR"):
        tls_lines.append("example.com %s" % tls_probe(ex_ip, "example.com"))
    else:
        tls_lines.append("example.com TLS skipped, doh=%s" % ex_ip)
    for ip, sni in TLS:
        tls_lines.append("%s sni=%s %s" % (ip, sni, tls_probe(ip, sni)))
    (out / "tls_summary.txt").write_text("\n".join(tls_lines) + "\n", encoding="utf-8")
    lines = ["=== probes start %s Asia/Shanghai ===" % time.strftime("%Y-%m-%d %H:%M:%S %Z")]
    lines += ["=== ports ==="] + port_rows + ["=== http_hashes ==="] + http_rows + ["=== tls ==="] + tls_lines
    lines.append("=== probes end %s ===" % time.strftime("%Y-%m-%d %H:%M:%S %Z"))
    (out / "run_meta.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
