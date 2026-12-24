#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Defensive FP v3: serial via proxy, fixed HTTPS hdr parse, banner-validated ports."""
import json, time, hashlib, ssl, subprocess, re, os
from datetime import datetime
from pathlib import Path
from collections import defaultdict
import socks

OUT = Path(os.environ.get("FP_OUT_DIR", "./fp_proxy_out"))
RAW = OUT / "raw"
RAW.mkdir(parents=True, exist_ok=True)
HTTP_PROXY = os.environ.get("FP_HTTP_PROXY", "http://127.0.0.1:8080")
SOCKS_HOST = os.environ.get("FP_SOCKS_HOST", "127.0.0.1")
SOCKS_PORT = int(os.environ.get("FP_SOCKS_PORT", "1080"))
SOCKS_PROXY_URL = f"socks5h://{SOCKS_HOST}:{SOCKS_PORT}"

_cfg_path = os.environ.get("FP_TARGETS_JSON", "")
if _cfg_path and Path(_cfg_path).is_file():
    _cfg = json.loads(Path(_cfg_path).read_text(encoding="utf-8"))
    P0P1 = _cfg.get("p0p1", [])
    EXTRA = _cfg.get("extra", [])
    SEED_HOSTS = _cfg.get("seed_hosts", {})
else:
    P0P1 = ["198.51.100.10"]
    EXTRA = []
    SEED_HOSTS = {"198.51.100.10": ["example.com"]}
# Conservative port sets — curl-validated for HTTP; banner for 21/22
WEB_PORTS_P0 = [80, 443, 8080, 8443]
WEB_PORTS_EX = [80, 443]
BANNER_PORTS = [21, 22]
OTHER_PORTS_P0 = [25, 53, 110, 143, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8000, 8081, 8888, 8989, 9200, 27017]

coverage, ports_rows, http_rows, tls_rows = [], [], [], []
ssh_rows, ftp_rows, favicon_rows = [], [], []

def note(m, s, d=""):
    coverage.append({"method": m, "status": s, "detail": d})
    print(f"[cov] {m}={s} {d}", flush=True)

def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()

def write_tsv(path, rows, fields):
    with open(path, "w", encoding="utf-8") as f:
        f.write("\t".join(fields) + "\n")
        for r in rows:
            f.write("\t".join(str(r.get(k, "")).replace("\t", " ").replace("\n", " ") for k in fields) + "\n")

def save():
    write_tsv(OUT/"ports.tsv", ports_rows, ["ip","port","state","detail","method","priority","validated"])
    write_tsv(OUT/"http_fp.tsv", http_rows,
        ["ip","port","host","scheme","status","server","via","title","location","x_powered_by",
         "www_authenticate","content_type","body_sha256_4k","body_len","favicon_sha256","favicon_len",
         "curl_rc","curl_err","proxy_path","egress_fail_yn","note"])
    write_tsv(OUT/"tls.tsv", tls_rows,
        ["ip","port","sni","cn","san","issuer","serial","not_before","not_after","alpn","tls_ver","cipher","note","proxy_path"])
    write_tsv(OUT/"ssh.tsv", ssh_rows, ["ip","port","open","banner","method"])
    write_tsv(OUT/"ftp.tsv", ftp_rows, ["ip","port","open","banner","method"])
    write_tsv(OUT/"favicon.tsv", favicon_rows, ["ip","port","host","http_code","len","sha256","mmh3"])
    write_tsv(OUT/"method_coverage.tsv", coverage, ["method","status","detail"])

def run_curl(args, timeout=18):
    cmd = ["curl.exe", "-sS", "--connect-timeout", "8", "--max-time", str(timeout)] + args
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout+6)
        return p.returncode, p.stdout, p.stderr.decode("utf-8", errors="replace")[:300]
    except subprocess.TimeoutExpired:
        return -1, b"", "timeout"
    except Exception as e:
        return -2, b"", str(e)[:200]

def parse_real_headers(hdr_bytes):
    """Skip proxy CONNECT '200 Connection established'; return last HTTP response status/headers."""
    text = hdr_bytes.decode("utf-8", errors="replace")
    # split on blank lines into blocks; find last HTTP/ block that is NOT Connection established
    blocks = re.split(r"\r?\n\r?\n", text)
    status, headers = "", {}
    for block in blocks:
        lines = [l for l in block.splitlines() if l.strip()]
        if not lines:
            continue
        if lines[0].startswith("HTTP/") and "Connection established" in lines[0]:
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

def banner_probe(ip, port, wait=3.0):
    """SOCKS connect + wait for banner. Validated only if banner matches expected pattern."""
    try:
        s = socks.socksocket()
        s.set_proxy(socks.SOCKS5, SOCKS_HOST, SOCKS_PORT)
        s.settimeout(5)
        s.connect((ip, port))
        s.settimeout(wait)
        data = b""
        try:
            while len(data) < 512:
                chunk = s.recv(256)
                if not chunk:
                    break
                data += chunk
                if port == 22 and b"\n" in data:
                    break
                if port == 21 and b"\n" in data:
                    break
        except Exception:
            pass
        s.close()
        btxt = data.decode("latin-1", errors="replace").strip().replace("\t"," ").replace("\r","\\r").replace("\n","\\n")[:200]
        if port == 22:
            ok = btxt.startswith("SSH-")
        elif port == 21:
            ok = btxt.startswith("220")
        else:
            ok = bool(btxt)
        return ok, btxt or "no_banner", "socks5_banner"
    except Exception as e:
        return False, type(e).__name__[:50], "socks5_banner"

def http_probe(ip, port, host=None, proxy_mode="http"):
    scheme = "https" if port in (443, 8443) else "http"
    tag = f"{ip}_{port}_{host or 'ip'}"
    hdr_file = RAW / f"hdr3_{tag}.txt"
    body_file = RAW / f"body3_{tag}.bin"
    if host:
        url = f"{scheme}://{host}:{port}/"
        resolve = ["--resolve", f"{host}:{port}:{ip}"]
    else:
        url = f"{scheme}://{ip}:{port}/"
        resolve = []
    if proxy_mode == "socks":
        px = ["--proxy", SOCKS_PROXY_URL]
        ppath = "socks5h"
    else:
        px = ["-x", HTTP_PROXY]
        ppath = "http_CONNECT"
    # -D captures headers; for HTTPS first block may be CONNECT
    args = px + ["-k", "-D", str(hdr_file), "-o", str(body_file),
                 "-A", "Mozilla/5.0 (compatible; DefensiveFP/1.0)",
                 "-w", "%{http_code}|%{size_download}|%{ssl_verify_result}"] + resolve + [url]
    rc, out, err = run_curl(args, timeout=18)
    curl_meta = out.decode("utf-8", errors="replace").strip() if out else ""
    status, headers, rawtxt = "", {}, ""
    if hdr_file.exists():
        status, headers, rawtxt = parse_real_headers(hdr_file.read_bytes())
    # if parse got nothing but -w has code, use that
    w_code = curl_meta.split("|")[0] if curl_meta else ""
    if not status and w_code and w_code not in ("000", ""):
        status = w_code
    body = body_file.read_bytes()[:65536] if body_file.exists() else b""
    body4k = body[:4096]
    title = extract_title(body)
    server = headers.get("server", "")
    eg = "Y" if ("pingora" in server.lower() and status in ("502", "503")) else "N"
    note_s = ""
    if rc != 0 and not status and not body:
        note_s = "HTTP_SILENT_OR_FAIL"
        if "timed out" in (err or "").lower() or rc == -1:
            note_s = "HTTP_TIMEOUT"
    if not status and not body and "Connection established" in rawtxt:
        note_s = "TLS_OR_HTTP_AFTER_CONNECT_FAIL"
    if "pingora" in server.lower():
        note_s = (note_s + ";PINGORA").strip(";")
    # proxy 502 without pingora
    if status == "502" and not server:
        note_s = (note_s + ";PROXY_502_NO_SERVER").strip(";")

    fav_sha, fav_len = "", 0
    if status and eg != "Y" and note_s not in ("HTTP_SILENT_OR_FAIL", "HTTP_TIMEOUT", "TLS_OR_HTTP_AFTER_CONNECT_FAIL") and int(status or 0) < 500:
        fav_file = RAW / f"fav3_{tag}.bin"
        fav_url = f"{scheme}://{host or ip}:{port}/favicon.ico"
        fa = px + ["-k", "-o", str(fav_file), "-w", "%{http_code}"] + resolve + [fav_url]
        _, codeb, _ = run_curl(fa, timeout=10)
        fav_code = codeb.decode().strip() if codeb else ""
        if fav_file.exists():
            fb = fav_file.read_bytes()
            fav_len = len(fb)
            if fav_len > 10 and fav_code.startswith("2"):
                fav_sha = sha256_bytes(fb)
                favicon_rows.append({"ip":ip,"port":port,"host":host or "","http_code":fav_code,
                                     "len":fav_len,"sha256":fav_sha,"mmh3":"N/A_no_mmh3"})

    # port validated open if we got real HTTP status or body
    validated_open = bool(status) or len(body) > 0

    return {
        "ip": ip, "port": port, "host": host or "", "scheme": scheme,
        "status": status, "server": server, "via": headers.get("via", ""),
        "title": title[:120], "location": headers.get("location", ""),
        "x_powered_by": headers.get("x-powered-by", ""),
        "www_authenticate": headers.get("www-authenticate", ""),
        "content_type": headers.get("content-type", ""),
        "body_sha256_4k": sha256_bytes(body4k) if body4k else "",
        "body_len": len(body), "favicon_sha256": fav_sha, "favicon_len": fav_len,
        "curl_rc": rc, "curl_err": (err or "")[:120], "proxy_path": ppath,
        "egress_fail_yn": eg, "note": note_s, "_validated_open": validated_open,
        "_curl_meta": curl_meta,
    }, validated_open

def tls_probe(ip, port=443, sni=None):
    result = {"ip":ip,"port":port,"sni":sni or "","cn":"","san":"","issuer":"","serial":"",
              "not_before":"","not_after":"","alpn":"","tls_ver":"","cipher":"","note":"",
              "proxy_path":"socks5_ssl"}
    try:
        raw = socks.socksocket()
        raw.set_proxy(socks.SOCKS5, SOCKS_HOST, SOCKS_PORT)
        raw.settimeout(10)
        raw.connect((ip, port))
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass
        ssock = ctx.wrap_socket(raw, server_hostname=sni or ip)
        der = ssock.getpeercert(binary_form=True)
        result["tls_ver"] = ssock.version() or ""
        result["cipher"] = (ssock.cipher() or ("","",""))[0]
        try:
            result["alpn"] = ssock.selected_alpn_protocol() or ""
        except Exception:
            pass
        der_path = RAW / f"tls3_{ip}_{port}_{sni or 'ip'}.der"
        der_path.write_bytes(der)
        openssl = None
        for cand in [r"C:\Program Files\Git\usr\bin\openssl.exe",
                     r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe", "openssl"]:
            try:
                subprocess.run([cand, "version"], capture_output=True, timeout=3, check=True)
                openssl = cand
                break
            except Exception:
                continue
        if openssl:
            p = subprocess.run([openssl,"x509","-inform","DER","-in",str(der_path),"-noout",
                                "-subject","-issuer","-serial","-dates","-ext","subjectAltName"],
                               capture_output=True, timeout=8)
            txt = p.stdout.decode("utf-8", errors="replace")
            (RAW/f"tls3_{ip}_{port}_{sni or 'ip'}.txt").write_text(txt, encoding="utf-8")
            for line in txt.splitlines():
                if line.startswith("subject="):
                    m = re.search(r"CN\s*=\s*([^,/]+)", line)
                    if m: result["cn"] = m.group(1).strip()
                elif line.startswith("issuer="):
                    m = re.search(r"CN\s*=\s*([^,/]+)", line)
                    result["issuer"] = m.group(1).strip() if m else line[7:][:120]
                elif line.startswith("serial="):
                    result["serial"] = line.split("=",1)[1].strip()
                elif line.startswith("notBefore="):
                    result["not_before"] = line.split("=",1)[1].strip()
                elif line.startswith("notAfter="):
                    result["not_after"] = line.split("=",1)[1].strip()
                elif "DNS:" in line:
                    result["san"] = ",".join(re.findall(r"DNS:([^,\s]+)", line))[:200]
        else:
            result["serial"] = "DER_SHA256:" + sha256_bytes(der)[:40]
            result["note"] = "no_openssl;der_saved"
            cert = ssock.getpeercert()
            if cert:
                subj = dict(x[0] for x in cert.get("subject", ()))
                iss = dict(x[0] for x in cert.get("issuer", ()))
                result["cn"] = subj.get("commonName","")
                result["issuer"] = iss.get("commonName","")
                result["not_before"] = cert.get("notBefore","")
                result["not_after"] = cert.get("notAfter","")
                result["san"] = ",".join(v for t,v in cert.get("subjectAltName",()) if t=="DNS")[:200]
        ssock.close()
    except Exception as e:
        msg = type(e).__name__ + ":" + str(e)[:100]
        result["note"] = ("TLS_SILENT_OR_FAIL:" if any(x in str(e) for x in ("EOF","timed out","reset","WRONG")) else "") + msg
    return result

def main():
    t0 = time.time()
    print("=== FP v3 serial start ===", flush=True)
    note("proxy_http", "OK", HTTP_PROXY)
    note("proxy_socks5", "OK", SOCKS_PROXY_URL)
    note("pysocks", "OK", "")
    note("mmh3", "N/A", "not installed")
    note("jarm", "N/A", "no jarm tool")
    note("parallel_portscan", "INVALIDATED", "SOCKS accept-all false positive; v3 uses banner/curl validation")

    rc, out, err = run_curl(["-x", HTTP_PROXY, "https://api.ipify.org"], timeout=20)
    egress = out.decode().strip() if out else f"FAIL:{err}"
    (OUT/"egress_ip.txt").write_text(egress+"\n", encoding="utf-8")
    print("EGRESS", egress, flush=True)
    note("egress_confirm", "OK" if egress.startswith("45.") else "FAIL", egress)

    all_ips = list(dict.fromkeys(P0P1 + EXTRA))
    open_web = defaultdict(set)  # validated via curl

    # --- 1) Banner ports 21/22 for P0P1 + EXTRA ---
    print("=== SSH/FTP banners ===", flush=True)
    for ip in all_ips:
        for port in BANNER_PORTS:
            ok, detail, method = banner_probe(ip, port, wait=3.5)
            pri = "P0P1" if ip in P0P1 else "LIVE_EXTRA"
            ports_rows.append({"ip":ip,"port":port,"state":"open" if ok else "closed_or_filtered",
                               "detail":detail,"method":method,"priority":pri,
                               "validated":"banner" if ok else "no_banner"})
            if ok and port == 22:
                ssh_rows.append({"ip":ip,"port":22,"open":"Y","banner":detail,"method":method})
            if ok and port == 21:
                ftp_rows.append({"ip":ip,"port":21,"open":"Y","banner":detail,"method":method})
            print(f"  banner {ip}:{port} ok={ok} {detail[:60]}", flush=True)
            time.sleep(0.15)
    note("ssh_banner_socks5", "OK", f"n={len(ssh_rows)}")
    note("ftp_banner_socks5", "OK", f"n={len(ftp_rows)}")
    save()

    # --- 2) HTTP 80/443 (+8080/8443 for P0) serial ---
    print("=== HTTP fingerprint (serial) ===", flush=True)
    for ip in all_ips:
        ports = WEB_PORTS_P0 if ip in P0P1 else WEB_PORTS_EX
        hosts = [None] + SEED_HOSTS.get(ip, [])
        for port in ports:
            for host in hosts:
                if host and port not in (80, 443):
                    continue
                print(f"  http {ip}:{port} host={host or '-'}", flush=True)
                row, vok = http_probe(ip, port, host, proxy_mode="http")
                # if core 80/443 failed hard, one retry via socks5h
                if port in (80, 443) and host is None and row.get("note") in ("HTTP_TIMEOUT","HTTP_SILENT_OR_FAIL","TLS_OR_HTTP_AFTER_CONNECT_FAIL"):
                    print(f"    retry socks5h {ip}:{port}", flush=True)
                    row2, vok2 = http_probe(ip, port, host, proxy_mode="socks")
                    if vok2 or (row2.get("status") and not row.get("status")):
                        row, vok = row2, vok2
                    time.sleep(0.2)
                http_rows.append(row)
                if vok:
                    open_web[ip].add(port)
                time.sleep(0.25)
        save()
    note("http_fp_curl_proxy", "OK", f"rows={len(http_rows)}")

    # record web ports into ports.tsv
    for ip in all_ips:
        ports = WEB_PORTS_P0 if ip in P0P1 else WEB_PORTS_EX
        pri = "P0P1" if ip in P0P1 else "LIVE_EXTRA"
        for port in ports:
            # already may have from banner; add web validation
            st = "open" if port in open_web[ip] else "closed_or_filtered_or_silent"
            # check if any http row has status
            any_ok = any(r["ip"]==ip and r["port"]==port and r.get("status") for r in http_rows)
            if any_ok:
                st = "open"
            ports_rows.append({"ip":ip,"port":port,"state":st,"detail":"curl_validated" if any_ok else "no_http_response",
                               "method":"curl_proxy","priority":pri,"validated":"http" if any_ok else "none"})

    # --- 3) Other ports: mark N/A unverified via SOCKS (document only, light sample) ---
    # For P0P1: try OTHER ports with VERY short banner/connect but mark unverified unless response
    print("=== Other ports (unverified SOCKS note only for P0; skip flood) ===", flush=True)
    note("tcp_other_ports", "SKIPPED_UNRELIABLE", "SOCKS accept-all; only 21/22 banner + HTTP curl validated")
    for ip in P0P1:
        for port in OTHER_PORTS_P0:
            ports_rows.append({"ip":ip,"port":port,"state":"not_probed_socks_unreliable",
                               "detail":"socks_false_positive_risk","method":"skipped","priority":"P0P1","validated":"none"})

    # --- 4) TLS ---
    print("=== TLS ===", flush=True)
    for ip in all_ips:
        # probe 443 always for P0; for extra if http suggested open or always try once
        hosts = [None] + SEED_HOSTS.get(ip, [])
        for sni in hosts:
            print(f"  tls {ip}:443 sni={sni or '-'}", flush=True)
            row = tls_probe(ip, 443, sni)
            tls_rows.append(row)
            time.sleep(0.2)
        if ip in P0P1 and 8443 in open_web[ip]:
            row = tls_probe(ip, 8443, None)
            tls_rows.append(row)
    note("tls_socks5_ssl", "OK", f"rows={len(tls_rows)}")
    openssl_ok = False
    for cand in [r"C:\Program Files\Git\usr\bin\openssl.exe",
                 r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe", "openssl"]:
        try:
            subprocess.run([cand,"version"], capture_output=True, timeout=3, check=True)
            note("openssl", "OK", cand); openssl_ok=True; break
        except Exception:
            pass
    if not openssl_ok:
        note("openssl", "N/A", "DER saved; Python ssl fallback")
    note("favicon_sha256", "OK", f"n={len(favicon_rows)}; mmh3=N/A")

    # --- clusters ---
    print("=== Clusters ===", flush=True)
    clusters = []
    cid = 1
    g = defaultdict(list)
    for r in http_rows:
        if r.get("egress_fail_yn") == "Y":
            continue
        if not r.get("body_sha256_4k") or int(r.get("body_len") or 0) == 0:
            continue
        key = (r.get("server",""), r.get("title",""), r.get("body_sha256_4k",""))
        g[key].append(r["ip"])
    for key, ips in g.items():
        u = sorted(set(ips))
        if len(u) >= 2:
            clusters.append({"cluster_id":f"PX{cid:03d}","signal":"SERVER_TITLE_BODYSHA",
                             "strength":"POTENTIAL_PIVOT" if key[1] else "WEAK",
                             "ips":",".join(u),"server":key[0],"title":key[1][:80],"body_sha256_4k":key[2]})
            cid += 1
    gs = defaultdict(list)
    for r in tls_rows:
        ser = r.get("serial") or ""
        if ser and not ser.startswith("DER_SHA256"):
            gs[ser].append(r["ip"])
    for ser, ips in gs.items():
        u = sorted(set(ips))
        if len(u) >= 2:
            clusters.append({"cluster_id":f"PX{cid:03d}","signal":"TLS_SERIAL","strength":"STRONG_PIVOT",
                             "ips":",".join(u),"server":"","title":"","body_sha256_4k":ser})
            cid += 1
    gf = defaultdict(list)
    for r in favicon_rows:
        if r.get("sha256"):
            gf[r["sha256"]].append(r["ip"])
    for sha, ips in gf.items():
        u = sorted(set(ips))
        if len(u) >= 2:
            clusters.append({"cluster_id":f"PX{cid:03d}","signal":"FAVICON_SHA256","strength":"POTENTIAL_PIVOT",
                             "ips":",".join(u),"server":"","title":"","body_sha256_4k":sha})
            cid += 1
    gb = defaultdict(list)
    for r in ssh_rows:
        b = r.get("banner","")
        if b.startswith("SSH-"):
            gb[b].append(r["ip"])
    for ban, ips in gb.items():
        u = sorted(set(ips))
        if len(u) >= 2:
            clusters.append({"cluster_id":f"PX{cid:03d}","signal":"SSH_BANNER","strength":"WEAK_SSH_BANNER",
                             "ips":",".join(u),"server":ban[:100],"title":"","body_sha256_4k":""})
            cid += 1
    write_tsv(OUT/"clusters.tsv", clusters,
              ["cluster_id","signal","strength","ips","server","title","body_sha256_4k"])
    save()
    meta = {"started": datetime.now().isoformat(), "elapsed_s": round(time.time()-t0,1),
            "egress": egress, "http": len(http_rows), "tls": len(tls_rows),
            "ssh": len(ssh_rows), "ftp": len(ftp_rows), "favicon": len(favicon_rows),
            "clusters": len(clusters)}
    (OUT/"meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print("=== DONE ===", json.dumps(meta), flush=True)

if __name__ == "__main__":
    main()
