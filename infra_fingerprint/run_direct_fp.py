#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Defensive DIRECT-egress fingerprint — no proxy, no exploits."""
import json, time, hashlib, ssl, subprocess, re, os, socket
from datetime import datetime
from pathlib import Path
from collections import defaultdict

OUT = Path(os.environ.get("FP_OUT_DIR", "./fp_direct_out"))
RAW = OUT / "raw"
RAW.mkdir(parents=True, exist_ok=True)

# Force no proxy in this process
for k in list(os.environ.keys()):
    if "PROXY" in k.upper():
        os.environ[k] = ""
os.environ["NO_PROXY"] = "*"
os.environ["no_proxy"] = "*"

_cfg_path = os.environ.get("FP_TARGETS_JSON", "")
if _cfg_path and Path(_cfg_path).is_file():
    _cfg = json.loads(Path(_cfg_path).read_text(encoding="utf-8"))
    PRIORITY = _cfg.get("priority", [])
    SEED_HOSTS = _cfg.get("seed_hosts", {})
else:
    PRIORITY = ["198.51.100.10"]
    SEED_HOSTS = {"198.51.100.10": ["example.com"]}
TCP_PORTS = [80, 443, 22, 21, 8080, 8000, 8081, 8989, 8443, 5432]
HTTP_PORTS = [80, 8080, 8000, 8081, 8989]
HTTPS_PORTS = [443, 8443]

coverage, ports_rows, http_rows, tls_rows, ssh_rows = [], [], [], [], []
compare_rows = []

def note(m, s, d=""):
    coverage.append({"method": m, "status": s, "detail": d})
    print(f"[cov] {m}={s} {d}", flush=True)

def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()

def write_tsv(path, rows, fields):
    with open(path, "w", encoding="utf-8") as f:
        f.write("\t".join(fields) + "\n")
        for r in rows:
            f.write("\t".join(str(r.get(k, "")).replace("\t", " ").replace("\n", " ").replace("\r", "") for k in fields) + "\n")

def save():
    write_tsv(OUT/"ports.tsv", ports_rows, ["ip","port","state","latency_ms","detail","method"])
    write_tsv(OUT/"http_fp.tsv", http_rows,
        ["ip","port","host","scheme","status","server","via","title","location","x_powered_by",
         "www_authenticate","content_type","body_sha256_4k","body_len","curl_rc","curl_err","path","note"])
    write_tsv(OUT/"tls.tsv", tls_rows,
        ["ip","port","sni","cn","san","issuer","serial","not_before","not_after","tls_ver","cipher","note","path"])
    write_tsv(OUT/"ssh.tsv", ssh_rows, ["ip","port","open","banner","method"])
    write_tsv(OUT/"method_coverage.tsv", coverage, ["method","status","detail"])
    write_tsv(OUT/"compare_proxy_vs_direct.tsv", compare_rows,
        ["ip","aspect","proxy_result","direct_result","newly_yielded","note"])

def run_curl(args, timeout=14):
    cmd = ["curl.exe", "-sS", "--noproxy", "*", "--connect-timeout", "5", "--max-time", str(timeout)] + args
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout+6)
        return p.returncode, p.stdout, p.stderr.decode("utf-8", errors="replace")[:300]
    except subprocess.TimeoutExpired:
        return -1, b"", "timeout"
    except Exception as e:
        return -2, b"", str(e)[:200]

def confirm_egress():
    rc, out, err = run_curl(["https://1.1.1.1/cdn-cgi/trace"], timeout=10)
    text = out.decode("utf-8", errors="replace")
    ip = ""
    for line in text.splitlines():
        if line.startswith("ip="):
            ip = line.split("=",1)[1].strip()
    (OUT/"egress_ip.txt").write_text(ip + "\n" + text + "\nerr=" + err + "\n", encoding="utf-8")
    note("egress_confirm", "OK" if ip else "FAIL", f"ip={ip} noproxy=*")
    return ip

def tcp_connect(ip, port, timeout=3.0):
    t0 = time.time()
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.close()
        ms = int((time.time()-t0)*1000)
        return True, ms, "connected"
    except socket.timeout:
        return False, int((time.time()-t0)*1000), "timeout"
    except Exception as e:
        return False, int((time.time()-t0)*1000), type(e).__name__ + ":" + str(e)[:80]

def ssh_banner(ip, port=22, timeout=3.0):
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        data = b""
        try:
            while len(data) < 256:
                chunk = s.recv(128)
                if not chunk:
                    break
                data += chunk
                if b"\n" in data:
                    break
        except Exception:
            pass
        s.close()
        btxt = data.decode("latin-1", errors="replace").strip().replace("\t"," ").replace("\r","\\r").replace("\n","\\n")[:200]
        ok = btxt.startswith("SSH-")
        return ok, btxt or "no_banner"
    except Exception as e:
        return False, type(e).__name__[:60]

def parse_headers(hdr_bytes):
    text = hdr_bytes.decode("utf-8", errors="replace")
    blocks = re.split(r"\r?\n\r?\n", text)
    status, headers = "", {}
    for block in blocks:
        lines = [l for l in block.splitlines() if l.strip()]
        if not lines:
            continue
        if lines[0].startswith("HTTP/"):
            parts = lines[0].split(None, 2)
            status = parts[1] if len(parts) > 1 else ""
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
    return status, headers, text

def extract_title(body):
    m = re.search(rb"<title[^>]*>([^<]{0,200})</title>", body, re.I)
    return m.group(1).decode("utf-8", errors="replace").strip() if m else ""

def http_probe(ip, port, host=None):
    scheme = "https" if port in HTTPS_PORTS else "http"
    tag = f"{ip}_{port}_{(host or 'ip').replace('.','_')}"
    hdr_file = RAW / f"hdr_{tag}.txt"
    body_file = RAW / f"body_{tag}.bin"
    if host:
        url = f"{scheme}://{host}:{port}/"
        args = ["-D", str(hdr_file), "-o", str(body_file), "-k", "-L", "--max-redirs", "2",
                "--resolve", f"{host}:{port}:{ip}", url]
    else:
        url = f"{scheme}://{ip}:{port}/"
        args = ["-D", str(hdr_file), "-o", str(body_file), "-k", "-L", "--max-redirs", "2", url]
    # Also get headers-only first for status
    rc, _, err = run_curl(args, timeout=12)
    hdr_bytes = hdr_file.read_bytes() if hdr_file.exists() else b""
    body = body_file.read_bytes() if body_file.exists() else b""
    status, headers, _ = parse_headers(hdr_bytes)
    title = extract_title(body[:65536])
    body4k = body[:4096]
    row = {
        "ip": ip, "port": port, "host": host or "", "scheme": scheme,
        "status": status, "server": headers.get("server",""),
        "via": headers.get("via",""), "title": title,
        "location": headers.get("location",""),
        "x_powered_by": headers.get("x-powered-by",""),
        "www_authenticate": headers.get("www-authenticate",""),
        "content_type": headers.get("content-type",""),
        "body_sha256_4k": sha256_bytes(body4k) if body4k else "",
        "body_len": len(body),
        "curl_rc": rc, "curl_err": err.replace("\n"," ")[:200],
        "path": "direct_noproxy",
        "note": "",
    }
    if not status and rc != 0:
        row["note"] = "HTTP_FAIL"
    elif status and row["server"]:
        row["note"] = "REAL_HTTP"
    elif status:
        row["note"] = "HTTP_NO_SERVER"
    http_rows.append(row)
    print(f"[http] {ip}:{port} host={host or '-'} status={status} server={row['server'][:40]} title={title[:40]} rc={rc}", flush=True)
    return row

def tls_probe(ip, port=443, sni=None):
    tag = f"{ip}_{port}_{(sni or 'ip').replace('.','_')}"
    note_s = ""
    cn = san = issuer = serial = nb = na = tls_ver = cipher = ""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni or ip) as ssock:
                tls_ver = ssock.version() or ""
                cipher_t = ssock.cipher()
                cipher = cipher_t[0] if cipher_t else ""
                der = ssock.getpeercert(binary_form=True)
                pem_path = RAW / f"tls_{tag}.der"
                pem_path.write_bytes(der or b"")
                # parse with cryptography if available, else ssl dict
                try:
                    from cryptography import x509
                    from cryptography.hazmat.backends import default_backend
                    cert = x509.load_der_x509_certificate(der, default_backend())
                    # CN
                    try:
                        attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
                        cn = attrs[0].value if attrs else ""
                    except Exception:
                        cn = ""
                    try:
                        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                        san = ",".join(ext.value.get_values_for_type(x509.DNSName))
                    except Exception:
                        san = ""
                    try:
                        iattrs = cert.issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
                        issuer = iattrs[0].value if iattrs else cert.issuer.rfc4514_string()
                    except Exception:
                        issuer = ""
                    serial = format(cert.serial_number, "X")
                    nb = cert.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S") if hasattr(cert, "not_valid_before_utc") else str(cert.not_valid_before)
                    na = cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S") if hasattr(cert, "not_valid_after_utc") else str(cert.not_valid_after)
                    note_s = "der_parsed"
                except ImportError:
                    # fallback openssl via curl -v not needed; mark got_der
                    note_s = "der_saved_no_cryptography"
                except Exception as e:
                    note_s = f"parse_err:{type(e).__name__}"
    except Exception as e:
        note_s = f"TLS_FAIL:{type(e).__name__}:{str(e)[:80]}"
        print(f"[tls] {ip}:{port} sni={sni or '-'} FAIL {note_s}", flush=True)
        tls_rows.append({
            "ip": ip, "port": port, "sni": sni or "", "cn": "", "san": "", "issuer": "",
            "serial": "", "not_before": "", "not_after": "", "tls_ver": "", "cipher": "",
            "note": note_s, "path": "direct_ssl"
        })
        return
    print(f"[tls] {ip}:{port} sni={sni or '-'} cn={cn} serial={serial[:20]} ver={tls_ver}", flush=True)
    tls_rows.append({
        "ip": ip, "port": port, "sni": sni or "", "cn": cn, "san": san, "issuer": issuer,
        "serial": serial, "not_before": nb, "not_after": na, "tls_ver": tls_ver, "cipher": cipher,
        "note": note_s, "path": "direct_ssl"
    })

def main():
    t0 = time.time()
    print("=== DIRECT FP START ===", flush=True)
    egress = confirm_egress()
    print(f"EGRESS={egress}", flush=True)
    proxy_egress = os.environ.get("PROXY_EGRESS_IP", "0.0.0.0")
    same_as_proxy = (egress == proxy_egress)
    note("egress_vs_proxy", "SAME" if same_as_proxy else "DIFFERENT",
         f"direct={egress} proxy={proxy_egress}")

    # TCP ports for all priority IPs
    for ip in PRIORITY:
        print(f"=== TCP {ip} ===", flush=True)
        for port in TCP_PORTS:
            ok, ms, detail = tcp_connect(ip, port, 3.0)
            ports_rows.append({
                "ip": ip, "port": port,
                "state": "open" if ok else "closed_or_filtered",
                "latency_ms": ms, "detail": detail, "method": "direct_socket"
            })
            print(f"  :{port} {'OPEN' if ok else 'FAIL'} {ms}ms {detail}", flush=True)

    # SSH banners
    for ip in PRIORITY:
        open22 = any(r["ip"]==ip and r["port"]==22 and r["state"]=="open" for r in ports_rows)
        if open22:
            ok, ban = ssh_banner(ip, 22)
            ssh_rows.append({"ip": ip, "port": 22, "open": "Y" if ok else "N", "banner": ban, "method": "direct_socket"})
            print(f"[ssh] {ip} ok={ok} {ban[:80]}", flush=True)
        else:
            ssh_rows.append({"ip": ip, "port": 22, "open": "N", "banner": "port_not_open", "method": "direct_socket"})

    # HTTP/HTTPS probes — IP + seed hosts
    for ip in PRIORITY:
        open_ports = {r["port"] for r in ports_rows if r["ip"]==ip and r["state"]=="open"}
        # Always attempt 80/443 even if TCP said closed (confirm), but prioritize open
        for port in [80, 443, 8080, 8443, 8000, 8081, 8989]:
            if port not in open_ports and port not in (80, 443):
                continue  # skip non-primary if closed
            # IP-based
            if port in HTTP_PORTS or port in HTTPS_PORTS:
                http_probe(ip, port, None)
            if port in HTTPS_PORTS:
                tls_probe(ip, port, None)
        # Seed hosts on 80/443
        for host in SEED_HOSTS.get(ip, []):
            if 80 in open_ports or True:
                http_probe(ip, 80, host)
            if 443 in open_ports or True:
                http_probe(ip, 443, host)
                tls_probe(ip, 443, host)

    # Build compare stubs (proxy results known from report)
    proxy_http_fail = {
        "89.110.93.25": "PROXY_502 / TLS_FAIL",
        "64.227.130.177": "PROXY_502 / TLS_FAIL",
        "46.101.172.27": "PROXY_502 / TLS_FAIL",
        "178.236.22.2": "PROXY_502 / TLS_FAIL",
        "178.236.22.8": "PROXY_502 / TLS_FAIL",
        "37.113.72.176": "PROXY_502 / TLS_FAIL",
        "62.113.66.137": "PROXY_502 / TLS_FAIL",
        "164.92.236.24": "REAL nginx+YY123+TLS LE",
    }
    for ip in PRIORITY:
        # summarize direct HTTP
        real_http = [r for r in http_rows if r["ip"]==ip and r.get("note")=="REAL_HTTP"]
        any_http = [r for r in http_rows if r["ip"]==ip and r.get("status")]
        real_tls = [r for r in tls_rows if r["ip"]==ip and r.get("cn")]
        ssh = next((r for r in ssh_rows if r["ip"]==ip), None)
        d_http = "; ".join(f":{r['port']} host={r['host'] or 'ip'} {r['status']} srv={r['server']} title={r['title'][:40]}" for r in (real_http or any_http[:3])) or "no_http"
        d_tls = "; ".join(f"CN={r['cn']} serial={r['serial'][:16]}" for r in real_tls) or "no_tls"
        newly = "Y" if (real_http or real_tls) and ip != "164.92.236.24" and "PROXY_502" in proxy_http_fail.get(ip,"") else ("CONTROL" if ip=="164.92.236.24" else "N")
        if real_http or real_tls:
            if ip != "164.92.236.24" and "PROXY_502" in proxy_http_fail.get(ip,""):
                newly = "Y"
        compare_rows.append({
            "ip": ip, "aspect": "http_tls",
            "proxy_result": proxy_http_fail.get(ip,""),
            "direct_result": f"HTTP[{d_http}] TLS[{d_tls}] SSH[{(ssh or {}).get('banner','')[:60]}]",
            "newly_yielded": newly,
            "note": f"egress={egress}"
        })

    elapsed = time.time() - t0
    meta = {
        "started": datetime.now().isoformat(timespec="seconds"),
        "elapsed_s": round(elapsed,1),
        "egress": egress,
        "same_as_proxy_egress": same_as_proxy,
        "proxy_egress_ref": proxy_egress,
        "http": len(http_rows),
        "tls": len(tls_rows),
        "ssh": len(ssh_rows),
        "ports": len(ports_rows),
        "path": "direct_noproxy",
    }
    (OUT/"meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    save()
    note("complete", "OK", f"elapsed={elapsed:.0f}s")
    save()
    print(f"=== DONE elapsed={elapsed:.0f}s egress={egress} ===", flush=True)

if __name__ == "__main__":
    main()
