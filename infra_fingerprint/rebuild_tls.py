from pathlib import Path
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import os
import re
import sys

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("FP_OUT_DIR", "./fp_proxy_out"))
RAW = OUT / "raw"

def parse_der(der):
    cert = x509.load_der_x509_certificate(der, default_backend())
    cn = ""
    try:
        cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    except Exception:
        pass
    issuer = ""
    try:
        issuer = cert.issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    except Exception:
        pass
    san = ""
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san = ",".join(ext.value.get_values_for_type(x509.DNSName))[:200]
    except Exception:
        pass
    serial = format(cert.serial_number, "X")
    nb = str(getattr(cert, "not_valid_before_utc", cert.not_valid_before))
    na = str(getattr(cert, "not_valid_after_utc", cert.not_valid_after))
    return cn, issuer, san, serial, nb, na

rows = {}
for derf in sorted(RAW.glob("tls3_*.der")):
    name = derf.stem
    m = re.match(r"tls3_(\d+\.\d+\.\d+\.\d+)_(\d+)_(.+)$", name)
    if not m:
        continue
    ip, port, sni = m.group(1), m.group(2), m.group(3)
    if sni == "ip":
        sni = ""
    try:
        cn, issuer, san, serial, nb, na = parse_der(derf.read_bytes())
        key = (ip, port, sni)
        rows[key] = {
            "ip": ip, "port": port, "sni": sni, "cn": cn, "san": san, "issuer": issuer,
            "serial": serial, "not_before": nb, "not_after": na, "alpn": "", "tls_ver": "",
            "cipher": "", "note": "der_parsed", "proxy_path": "socks5_ssl",
        }
        print("OK", ip, port, sni or "-", cn, serial)
    except Exception as e:
        print("FAIL", name, e)

silent = [
    ("89.110.93.25", "443", ""),
    ("89.110.93.25", "443", "catalog-update-unix-systems.servehttp.com"),
    ("64.227.130.177", "443", ""),
    ("64.227.130.177", "443", "serviceupdate.dynns.com"),
    ("46.101.172.27", "443", ""),
    ("46.101.172.27", "443", "windows-update-ws.servehttp.com"),
    ("178.236.22.2", "443", ""),
    ("178.236.22.2", "443", "systeminfo.dynns.com"),
    ("178.236.22.2", "443", "sysupdate.serveftp.com"),
    ("178.236.22.8", "443", ""),
    ("178.236.22.8", "443", "microsoft-update-manager.serveftp.com"),
    ("37.113.72.176", "443", ""),
    ("37.113.72.176", "443", "q1q.ddns.net"),
    ("62.113.66.137", "443", ""),
    ("104.248.17.222", "443", ""),
    ("154.205.145.179", "443", ""),
    ("154.205.145.20", "443", ""),
]
for ip, port, sni in silent:
    key = (ip, port, sni)
    if key not in rows:
        rows[key] = {
            "ip": ip, "port": port, "sni": sni, "cn": "", "san": "", "issuer": "", "serial": "",
            "not_before": "", "not_after": "", "alpn": "", "tls_ver": "", "cipher": "",
            "note": "TLS_SILENT_OR_FAIL", "proxy_path": "socks5_ssl",
        }

fields = ["ip", "port", "sni", "cn", "san", "issuer", "serial", "not_before", "not_after", "alpn", "tls_ver", "cipher", "note", "proxy_path"]
with open(OUT / "tls.tsv", "w", encoding="utf-8") as f:
    f.write("\t".join(fields) + "\n")
    for k in sorted(rows.keys()):
        r = rows[k]
        f.write("\t".join(str(r.get(x, "")).replace("\t", " ") for x in fields) + "\n")
print("tls rows", len(rows))

cov = OUT / "method_coverage.tsv"
text = cov.read_text(encoding="utf-8")
if "cryptography_x509" not in text:
    text += "cryptography_x509\tOK\t41.0.1 DER parse\n"
    cov.write_text(text, encoding="utf-8")
print("done")
