#!/usr/bin/env python3
"""Defensive port + HTTP fingerprint for UAT-6275. No exploits/brute/vuln payloads."""
import asyncio, hashlib, json, os, re, socket, subprocess, ssl, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from html.parser import HTMLParser

OUT = Path(os.environ.get("FP_OUT_DIR", "./http_port_fp_out"))
RAW = OUT / "raw"
RAW.mkdir(parents=True, exist_ok=True)

PORTS = [22,80,443,8080,8443,8000,8081,8989,3389,445,53,25,21,3306,5432,6379,9200]
HTTP_PORTS = {80,443,8080,8443,8000,8081,8989}
TLS_PORTS = {443,8443}

SERVICE_HINT = {
    22:"ssh",80:"http",443:"https",8080:"http-alt",8443:"https-alt",
    8000:"http-alt",8081:"http-alt",8989:"http-alt",3389:"rdp",445:"smb",
    53:"dns",25:"smtp",21:"ftp",3306:"mysql",5432:"postgres",6379:"redis",9200:"elasticsearch"
}

# Priority P0/P1
_cfg_path = os.environ.get("FP_TARGETS_JSON", "")
if _cfg_path and Path(_cfg_path).is_file():
    _cfg = json.loads(Path(_cfg_path).read_text(encoding="utf-8"))
    PRIORITY = _cfg.get("priority", [])
    HOST_MAP = _cfg.get("host_map", {})
else:
    PRIORITY = ["198.51.100.10"]
    HOST_MAP = {"198.51.100.10": ["example.com"]}

# Other LIVE IPs for light pass
OTHER_LIVE = []
with open(os.environ.get("FP_IPS_TSV", str(OUT / "ips.tsv"))) as f:
    next(f)
    for line in f:
        ip = line.split("\t")[0].strip()
        if ip and ip not in PRIORITY:
            OTHER_LIVE.append(ip)

CONNECT_TIMEOUT = 2.0
HTTP_TIMEOUT = 5

class TitleParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.title = ""
    def handle_starttag(self, tag, attrs):
        if tag.lower() == "title":
            self.in_title = True
    def handle_endtag(self, tag):
        if tag.lower() == "title":
            self.in_title = False
    def handle_data(self, data):
        if self.in_title:
            self.title += data

def extract_title(body: str) -> str:
    try:
        p = TitleParser()
        p.feed(body[:8192])
        return re.sub(r"\s+", " ", p.title).strip()[:200]
    except Exception:
        return ""

def is_pingora_502(headers: str, body: str) -> bool:
    h = (headers or "").lower()
    b = (body or "").lower()
    if "pingora" in h or "pingora" in b:
        return True
    if "server: pingora" in h:
        return True
    # common sandbox egress fail pattern
    if "502" in headers[:80] and ("bad gateway" in b or "pingora" in b):
        return True
    return False

async def tcp_probe(ip: str, port: int) -> dict:
    t0 = time.monotonic()
    try:
        fut = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(fut, timeout=CONNECT_TIMEOUT)
        # try light banner read (non-blocking short)
        banner = ""
        try:
            writer.write(b"\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(256), timeout=0.8)
            banner = data.decode("latin-1", errors="replace").replace("\n"," ").replace("\r"," ")[:120]
        except Exception:
            pass
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        elapsed = time.monotonic() - t0
        return {"ip":ip,"port":port,"state":"open","service_hint":SERVICE_HINT.get(port,""),
                "banner_snip":banner,"notes":f"rtt={elapsed:.2f}s"}
    except asyncio.TimeoutError:
        return {"ip":ip,"port":port,"state":"filtered","service_hint":SERVICE_HINT.get(port,""),
                "banner_snip":"","notes":"timeout"}
    except ConnectionRefusedError:
        return {"ip":ip,"port":port,"state":"closed","service_hint":SERVICE_HINT.get(port,""),
                "banner_snip":"","notes":"refused"}
    except OSError as e:
        # network unreachable etc
        errno = getattr(e, "errno", None)
        state = "filtered"
        if errno in (111,):  # ECONNREFUSED sometimes as OSError
            state = "closed"
        return {"ip":ip,"port":port,"state":state,"service_hint":SERVICE_HINT.get(port,""),
                "banner_snip":"","notes":f"oserr={e}"}
    except Exception as e:
        return {"ip":ip,"port":port,"state":"error","service_hint":SERVICE_HINT.get(port,""),
                "banner_snip":"","notes":str(e)[:80]}

async def scan_ports(ip: str, ports=None, concurrency=40) -> list:
    ports = ports or PORTS
    sem = asyncio.Semaphore(concurrency)
    async def one(p):
        async with sem:
            return await tcp_probe(ip, p)
    return await asyncio.gather(*[one(p) for p in ports])

def curl_headers(url: str, resolve: str = None) -> tuple:
    cmd = ["curl","-sI","--max-time",str(HTTP_TIMEOUT),"-k","--http1.1",
           "-A","Mozilla/5.0 (compatible; UAT6275-defensive-fp/1.0)",
           "--connect-timeout","3"]
    if resolve:
        cmd += ["--resolve", resolve]
    cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=HTTP_TIMEOUT+3)
        out = r.stdout.decode("latin-1", errors="replace")
        err = r.stderr.decode("latin-1", errors="replace")
        return out, err, r.returncode
    except Exception as e:
        return "", str(e), -1

def curl_body(url: str, resolve: str = None, nbytes=4096) -> tuple:
    cmd = ["curl","-s","--max-time",str(HTTP_TIMEOUT),"-k","--http1.1",
           "-A","Mozilla/5.0 (compatible; UAT6275-defensive-fp/1.0)",
           "--connect-timeout","3","-L","--max-redirs","2",
           "-r",f"0-{nbytes-1}"]
    # range may not work on all; use head via python after
    cmd = ["curl","-s","--max-time",str(HTTP_TIMEOUT),"-k","--http1.1",
           "-A","Mozilla/5.0 (compatible; UAT6275-defensive-fp/1.0)",
           "--connect-timeout","3"]
    if resolve:
        cmd += ["--resolve", resolve]
    cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=HTTP_TIMEOUT+3)
        body = r.stdout[:nbytes]
        return body, r.returncode
    except Exception as e:
        return b"", -1

def parse_header_field(headers: str, name: str) -> str:
    # case-insensitive
    for line in headers.splitlines():
        if ":" in line:
            k,v = line.split(":",1)
            if k.strip().lower() == name.lower():
                return v.strip()
    return ""

def status_from_headers(headers: str) -> str:
    for line in headers.splitlines():
        if line.upper().startswith("HTTP/"):
            parts = line.split()
            if len(parts) >= 2:
                return parts[1]
    return ""

def openssl_cert(ip: str, port: int, sni: str = None) -> dict:
    """Collect peer cert fields via openssl s_client."""
    target = f"{ip}:{port}"
    cmd = ["openssl","s_client","-connect",target,"-showcerts"]
    if sni:
        cmd += ["-servername", sni]
    else:
        cmd += ["-noservername"] if False else []  # still connect without SNI by omitting -servername
    # Use -servername only when provided
    try:
        r = subprocess.run(cmd, input=b"", capture_output=True, timeout=8)
        out = r.stdout.decode("latin-1", errors="replace") + r.stderr.decode("latin-1", errors="replace")
    except Exception as e:
        return {"error": str(e), "cn":"", "san":"", "issuer":"", "not_before":"", "not_after":"", "serial":""}

    # Save raw
    tag = sni or "nosni"
    safe = re.sub(r"[^a-zA-Z0-9._-]","_", f"{ip}_{port}_{tag}")
    (RAW / f"tls_{safe}.txt").write_text(out[:50000], encoding="utf-8", errors="replace")

    # Extract PEM and parse with openssl x509
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if not pems:
        return {"error":"no_cert","cn":"", "san":"", "issuer":"", "not_before":"", "not_after":"", "serial":"",
                "raw_snip": out[:200].replace("\n"," ")}

    pem = pems[0]
    try:
        r2 = subprocess.run(["openssl","x509","-noout","-subject","-issuer","-dates","-serial","-ext","subjectAltName"],
                            input=pem.encode(), capture_output=True, timeout=5)
        info = r2.stdout.decode("latin-1", errors="replace") + r2.stderr.decode("latin-1", errors="replace")
    except Exception as e:
        return {"error": str(e), "cn":"", "san":"", "issuer":"", "not_before":"", "not_after":"", "serial":""}

    def grab(pat, text):
        m = re.search(pat, text, re.I|re.M)
        return m.group(1).strip() if m else ""

    subject = grab(r"subject=(.*)", info)
    cn = ""
    m = re.search(r"CN\s*=\s*([^,/]+)", subject)
    if m:
        cn = m.group(1).strip()
    issuer = grab(r"issuer=(.*)", info)
    not_before = grab(r"notBefore=(.*)", info)
    not_after = grab(r"notAfter=(.*)", info)
    serial = grab(r"serial=(.*)", info)
    san = ""
    # SAN often after subjectAltName header
    m = re.search(r"subjectAltName.*?X509v3 Subject Alternative Name:\s*\n\s*(.+)", info, re.S|re.I)
    if not m:
        m = re.search(r"DNS:[^\n]+", info)
        if m:
            san = m.group(0).strip()
    else:
        san = m.group(1).strip().replace("\n"," ")[:300]
    if not san:
        # try simpler
        sans = re.findall(r"DNS:([^\s,]+)", info)
        if sans:
            san = ",".join(sans[:10])

    return {"error":"", "cn":cn, "san":san, "issuer":issuer[:200], "not_before":not_before,
            "not_after":not_after, "serial":serial, "subject":subject[:200]}

def http_fingerprint(ip: str, port: int, host: str = None) -> dict:
    scheme = "https" if port in TLS_PORTS or port == 443 else "http"
    # For non-standard TLS ports treat as https if in TLS_PORTS
    if port in (443,8443):
        scheme = "https"
    else:
        scheme = "http"

    url = f"{scheme}://{host or ip}:{port}/" if port not in (80,443) else f"{scheme}://{host or ip}/"
    # Always use --resolve when host is set, or when using IP with host header via resolve IP:port:IP
    resolve = None
    if host:
        resolve = f"{host}:{port}:{ip}"
        url = f"{scheme}://{host}:{port}/" if port not in (80,443) else f"{scheme}://{host}/"
    else:
        # force connect to IP even if somehow DNS
        resolve = f"{ip}:{port}:{ip}"

    headers, herr, hrc = curl_headers(url, resolve)
    body_b, brc = curl_body(url, resolve)
    body = body_b.decode("latin-1", errors="replace")
    body_sha = hashlib.sha256(body_b[:4096]).hexdigest() if body_b else ""

    status = status_from_headers(headers)
    server = parse_header_field(headers, "Server")
    via = parse_header_field(headers, "Via")
    location = parse_header_field(headers, "Location")
    ctype = parse_header_field(headers, "Content-Type")
    www_auth = parse_header_field(headers, "WWW-Authenticate")
    powered = parse_header_field(headers, "X-Powered-By")
    title = extract_title(body)

    egress = "Y" if is_pingora_502(headers, body) else "N"
    # also check Via/server for Cloudflare etc
    notes = []
    if via:
        notes.append(f"Via={via[:80]}")
    if www_auth:
        notes.append(f"WWW-Auth={www_auth[:80]}")
    if powered:
        notes.append(f"XPB={powered[:60]}")
    if ctype:
        notes.append(f"CT={ctype[:60]}")
    if herr and hrc != 0 and not headers:
        notes.append(f"curl_err={herr[:60]}")
    if egress == "Y":
        notes.append("EGRESS_FAIL_Pingora")

    # save raw
    safe_host = re.sub(r"[^a-zA-Z0-9._-]","_", host or "ip")
    (RAW / f"http_{ip}_{port}_{safe_host}.hdr").write_text(headers[:20000], encoding="utf-8", errors="replace")
    (RAW / f"http_{ip}_{port}_{safe_host}.body").write_bytes(body_b[:8192])

    cert_cn = cert_serial = ""
    if scheme == "https" and egress != "Y":
        cert = openssl_cert(ip, port, host)
        cert_cn = cert.get("cn","")
        cert_serial = cert.get("serial","")
        if cert.get("san"):
            notes.append(f"SAN={cert['san'][:100]}")
        if cert.get("issuer"):
            notes.append(f"issuer={cert['issuer'][:80]}")
        if cert.get("not_after"):
            notes.append(f"notAfter={cert['not_after']}")
        if cert.get("error") and not cert_cn:
            notes.append(f"tls_err={cert['error']}")
            if cert.get("raw_snip"):
                notes.append(cert["raw_snip"][:80])
        # also nosni once per IP:port if host was set — handled by caller

    return {
        "ip":ip,"port":port,"host_header":host or "",
        "status":status,"server":server,"title":title,"redir":location,
        "cert_cn":cert_cn,"cert_serial":cert_serial,
        "body_sha256_4k":body_sha,"egress_fail_yn":egress,
        "notes":"; ".join(notes)[:500]
    }

async def main():
    all_port_rows = []
    all_http_rows = []
    open_map = {}  # ip -> list of open ports

    # Phase 1: Priority full port scan
    print(f"[*] Phase1: port scan {len(PRIORITY)} priority IPs ...")
    for ip in PRIORITY:
        print(f"  scanning {ip}")
        rows = await scan_ports(ip)
        all_port_rows.extend(rows)
        open_ports = [r["port"] for r in rows if r["state"]=="open"]
        open_map[ip] = open_ports
        print(f"    open: {open_ports}")

    # Phase 2: light pass other LIVE — only HTTP-ish ports to save time
    light_ports = [22,80,443,8080,8443,8000,8081,8989]
    print(f"[*] Phase2: light port scan {len(OTHER_LIVE)} other LIVE IPs ...")
    for ip in OTHER_LIVE:
        print(f"  scanning {ip} (light)")
        rows = await scan_ports(ip, ports=light_ports, concurrency=20)
        all_port_rows.extend(rows)
        open_ports = [r["port"] for r in rows if r["state"]=="open"]
        open_map[ip] = open_ports
        print(f"    open: {open_ports}")

    # Phase 3: HTTP fingerprint
    print("[*] Phase3: HTTP fingerprints ...")
    for ip, open_ports in open_map.items():
        http_ports = [p for p in open_ports if p in HTTP_PORTS]
        seeds = HOST_MAP.get(ip, [])
        # Always try IP-literal host for each open HTTP port
        for port in http_ports:
            print(f"  HTTP {ip}:{port} (IP host)")
            try:
                row = await asyncio.get_event_loop().run_in_executor(None, http_fingerprint, ip, port, None)
                all_http_rows.append(row)
                print(f"    status={row['status']} server={row['server']} egress={row['egress_fail_yn']} title={row['title'][:40]}")
            except Exception as e:
                all_http_rows.append({
                    "ip":ip,"port":port,"host_header":"","status":"","server":"","title":"",
                    "redir":"","cert_cn":"","cert_serial":"","body_sha256_4k":"",
                    "egress_fail_yn":"N","notes":f"exception={e}"
                })
            # With each seed Host
            for host in seeds:
                print(f"  HTTP {ip}:{port} Host={host}")
                try:
                    row = await asyncio.get_event_loop().run_in_executor(None, http_fingerprint, ip, port, host)
                    all_http_rows.append(row)
                    print(f"    status={row['status']} server={row['server']} egress={row['egress_fail_yn']} cn={row['cert_cn']}")
                except Exception as e:
                    all_http_rows.append({
                        "ip":ip,"port":port,"host_header":host,"status":"","server":"","title":"",
                        "redir":"","cert_cn":"","cert_serial":"","body_sha256_4k":"",
                        "egress_fail_yn":"N","notes":f"exception={e}"
                    })

        # For priority IPs with NO open HTTP ports still recorded: try 80/443 anyway (may be filtered)
        if ip in PRIORITY and not http_ports:
            for port in (80,443):
                print(f"  HTTP attempt (no open) {ip}:{port}")
                seeds_try = [None] + seeds
                for host in seeds_try:
                    try:
                        row = await asyncio.get_event_loop().run_in_executor(None, http_fingerprint, ip, port, host)
                        row["notes"] = (row.get("notes","") + "; forced_attempt_port_not_open").strip("; ")
                        all_http_rows.append(row)
                    except Exception as e:
                        all_http_rows.append({
                            "ip":ip,"port":port,"host_header":host or "","status":"","server":"","title":"",
                            "redir":"","cert_cn":"","cert_serial":"","body_sha256_4k":"",
                            "egress_fail_yn":"N","notes":f"forced_attempt; exception={e}"
                        })

        # Extra: nosni TLS once for open 443/8443 on priority
        if ip in PRIORITY:
            for port in open_ports:
                if port in TLS_PORTS:
                    print(f"  TLS nosni {ip}:{port}")
                    cert = await asyncio.get_event_loop().run_in_executor(None, openssl_cert, ip, port, None)
                    # record as http row notes supplement if we have cert
                    if cert.get("cn") or cert.get("serial"):
                        # find existing IP-literal https row and enrich if empty
                        for row in all_http_rows:
                            if row["ip"]==ip and row["port"]==port and not row["host_header"]:
                                if not row["cert_cn"]:
                                    row["cert_cn"] = cert.get("cn","")
                                if not row["cert_serial"]:
                                    row["cert_serial"] = cert.get("serial","")
                                extra = f"nosni_cn={cert.get('cn')}; nosni_serial={cert.get('serial')}"
                                row["notes"] = (row.get("notes","") + "; " + extra).strip("; ")

    # Write ports.tsv
    ports_path = OUT / "ports.tsv"
    with ports_path.open("w") as f:
        f.write("ip\tport\tstate\tservice_hint\tbanner_snip\tnotes\n")
        for r in all_port_rows:
            f.write(f"{r['ip']}\t{r['port']}\t{r['state']}\t{r['service_hint']}\t{r['banner_snip']}\t{r['notes']}\n")

    http_path = OUT / "http_fp.tsv"
    with http_path.open("w") as f:
        f.write("ip\tport\thost_header\tstatus\tserver\ttitle\tredir\tcert_cn\tcert_serial\tbody_sha256_4k\tegress_fail_yn\tnotes\n")
        for r in all_http_rows:
            def esc(x):
                return str(x or "").replace("\t"," ").replace("\n"," ").replace("\r"," ")
            f.write("\t".join(esc(r[k]) for k in
                ["ip","port","host_header","status","server","title","redir","cert_cn","cert_serial","body_sha256_4k","egress_fail_yn","notes"]) + "\n")

    # Clustering: shared Server+title+body_sha (excluding egress fails), and cert serial
    clusters = []
    from collections import defaultdict
    by_fp = defaultdict(list)
    by_cert = defaultdict(list)
    by_server_title = defaultdict(list)

    for r in all_http_rows:
        if r.get("egress_fail_yn") == "Y":
            continue
        if not r.get("status"):
            continue
        key_st = f"server={r.get('server','')}|title={r.get('title','')}|sha={r.get('body_sha256_4k','')[:16]}"
        if r.get("server") or r.get("title") or r.get("body_sha256_4k"):
            by_fp[key_st].append(f"{r['ip']}:{r['port']}:{r.get('host_header') or '-'}")
            by_server_title[f"server={r.get('server','')}|title={r.get('title','')}"].append(
                f"{r['ip']}:{r['port']}")
        if r.get("cert_serial"):
            by_cert[r["cert_serial"]].append(f"{r['ip']}:{r['port']}:{r.get('cert_cn','')}")

    cluster_rows = []
    cid = 0
    for k, members in by_fp.items():
        ips = sorted(set(m.split(":")[0] for m in members))
        if len(ips) >= 2:
            cid += 1
            cluster_rows.append({
                "cluster_id": f"FP{cid:03d}",
                "type": "server_title_sha",
                "fingerprint": k,
                "ips": ",".join(ips),
                "members": ";".join(sorted(set(members))),
                "ip_count": len(ips),
                "signal": "POTENTIAL_PIVOT" if len(ips)>=2 else "single",
                "caveat": "shared_hosting_noise_possible"
            })
    for k, members in by_cert.items():
        ips = sorted(set(m.split(":")[0] for m in members))
        if len(ips) >= 2 or len(set(members)) >= 2:
            cid += 1
            signal = "POTENTIAL_PIVOT" if len(ips)>=2 else "same_ip_multi_host"
            cluster_rows.append({
                "cluster_id": f"CERT{cid:03d}",
                "type": "cert_serial",
                "fingerprint": f"serial={k}",
                "ips": ",".join(ips),
                "members": ";".join(sorted(set(members))),
                "ip_count": len(ips),
                "signal": signal,
                "caveat": "shared_cert_or_SAN_bundle"
            })
    # also same server+title across IPs (weaker)
    for k, members in by_server_title.items():
        ips = sorted(set(m.split(":")[0] for m in members))
        if len(ips) >= 2:
            # skip if already covered by stronger fp with same ips
            cid += 1
            cluster_rows.append({
                "cluster_id": f"ST{cid:03d}",
                "type": "server_title",
                "fingerprint": k,
                "ips": ",".join(ips),
                "members": ";".join(sorted(set(members))),
                "ip_count": len(ips),
                "signal": "WEAK_PIVOT_CANDIDATE",
                "caveat": "default_page_noise_high"
            })

    clusters_path = OUT / "clusters_fp.tsv"
    with clusters_path.open("w") as f:
        f.write("cluster_id\ttype\tfingerprint\tips\tmembers\tip_count\tsignal\tcaveat\n")
        for r in cluster_rows:
            f.write("\t".join(str(r[k]).replace("\t"," ") for k in
                ["cluster_id","type","fingerprint","ips","members","ip_count","signal","caveat"]) + "\n")

    # summary json for report gen
    summary = {
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S Asia/Shanghai"),
        "priority": PRIORITY,
        "other_count": len(OTHER_LIVE),
        "open_map": {k:v for k,v in open_map.items()},
        "port_rows": len(all_port_rows),
        "http_rows": len(all_http_rows),
        "clusters": len(cluster_rows),
        "egress_fails": sum(1 for r in all_http_rows if r.get("egress_fail_yn")=="Y"),
        "real_http": sum(1 for r in all_http_rows if r.get("egress_fail_yn")=="N" and r.get("status")),
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("[*] Done.", summary)

if __name__ == "__main__":
    asyncio.run(main())
