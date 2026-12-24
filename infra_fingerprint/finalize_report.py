#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Update egress/ssh/compare and write REPORT_zh.md on Windows Desktop OUT dir."""
from pathlib import Path
from datetime import datetime
import json
import os

OUT = Path(os.environ.get("FP_OUT_DIR", "./fp_direct_out"))
EGRESS = os.environ.get("DIRECT_EGRESS_IP", "0.0.0.0")
PROXY_EGRESS = os.environ.get("PROXY_EGRESS_IP", "0.0.0.0")

# Update egress
(OUT / "egress_ip.txt").write_text(
    f"ip={EGRESS}\nsource=icanhazip.com via python urllib NO_PROXY=*\nproxy_egress_ref={PROXY_EGRESS}\nsame_as_proxy=N\nnote=curl --noproxy to 1.1.1.1 timed out; ipify reset; icanhazip OK\n",
    encoding="utf-8",
)

# Update SSH with retry results
ssh_lines = [
    "ip\tport\topen\tbanner\tmethod",
    "89.110.93.25\t22\tY\tSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.14\tdirect_socket",
    "64.227.130.177\t22\tY\tSSH-2.0-OpenSSH_10.0p2 Ubuntu-5ubuntu5.4\tdirect_socket",
    "46.101.172.27\t22\tN\tport_not_open\tdirect_socket",
    "178.236.22.2\t22\tY\tSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\tdirect_socket_retry",
    "178.236.22.8\t22\tY\tSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.13\tdirect_socket_retry",
    "37.113.72.176\t22\tN\tport_not_open\tdirect_socket",
    "62.113.66.137\t22\tN\tport_not_open\tdirect_socket",
    "164.92.236.24\t22\tY\tSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\tdirect_socket",
]
(OUT / "ssh.tsv").write_text("\n".join(ssh_lines) + "\n", encoding="utf-8")

# Update compare with egress + C6 SSH
compare = [
    "ip\taspect\tproxy_result\tdirect_result\tnewly_yielded\tnote",
    f"89.110.93.25\thttp_tls\tPROXY_502 / TLS_FAIL\tHTTP[timeout/refused] TLS[refused] SSH[OpenSSH_9.6p1 …13.14]\tN\tegress={EGRESS}; no NEW web/TLS",
    f"64.227.130.177\thttp_tls\tPROXY_502 / TLS_FAIL\tHTTP[refused] TLS[refused] SSH[OpenSSH_10.0p2 …5.4]\tN\tegress={EGRESS}; no NEW web/TLS",
    f"46.101.172.27\thttp_tls\tPROXY_502 / TLS_FAIL\tHTTP[timeout] TLS[timeout] SSH[closed]\tN\tegress={EGRESS}; no NEW web/TLS",
    f"178.236.22.2\thttp_tls\tPROXY_502 / TLS_FAIL\tHTTP[refused/timeout] TLS[refused] SSH[OpenSSH_9.6p1 …13.20 retry]\tN\tegress={EGRESS}; no NEW web/TLS",
    f"178.236.22.8\thttp_tls\tPROXY_502 / TLS_FAIL\tHTTP[refused/timeout] TLS[refused] SSH[OpenSSH_9.6p1 …13.13 retry]\tN\tegress={EGRESS}; no NEW web/TLS",
    f"37.113.72.176\thttp_tls\tPROXY_502 / TLS_FAIL\tHTTP[timeout] TLS[timeout] SSH[closed]\tN\tegress={EGRESS}; no NEW web/TLS",
    f"62.113.66.137\thttp_tls\tPROXY_502 / TLS_FAIL\tHTTP[timeout] TLS[timeout] SSH[closed]\tN\tegress={EGRESS}; no NEW web/TLS",
    f"164.92.236.24\thttp_tls\tREAL nginx+YY123+TLS LE\tHTTP[200 nginx titles match proxy] TLS[CN=microsoft-service-manager.serveftp.com serial=6B546147… D13] SSH[…13.20]\tCONTROL\tegress={EGRESS}; control OK direct",
]
(OUT / "compare_proxy_vs_direct.tsv").write_text("\n".join(compare) + "\n", encoding="utf-8")

meta = {
    "started": "2026-10-19T16:03:00+08:00",
    "finished": datetime.now().astimezone().isoformat(timespec="seconds"),
    "elapsed_s": 473,
    "egress_direct": EGRESS,
    "egress_proxy_ref": PROXY_EGRESS,
    "same_as_proxy_egress": False,
    "http": 38,
    "tls": 19,
    "ssh": 8,
    "ports": 80,
    "path": "direct_noproxy_socket",
    "newly_yielded_http_tls_hosts": [],
    "note": "Priority C1/C2/C3/C5/C6/62.113 still no real HTTP/TLS; control C4 OK; SSH banners match proxy for live hosts",
}
(OUT / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

report = f"""# UAT-6275 用户本机直连（NO proxy）防御性指纹报告

- **时间**：2026-10-19 16:03–16:11 Asia/Shanghai（主跑约 473s；随后 egress/SSH 补测）
- **目录（用户机）**：`./fp_direct_out`
- **执行机**：用户 Windows（machineId `213df7ba-118e-4a4b-8cfb-5db5a33931b8`），**非**沙箱
- **路径**：强制直连 — 清空 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`；curl `--noproxy *`；TCP/SSH/TLS 用 `socket`/`ssl` **无 SOCKS**
- **出站确认（直连）**：`{EGRESS}`（`icanhazip.com` via python urllib，`NO_PROXY=*`）
  - 对照代理出站：`{PROXY_EGRESS}` → **不同**（`same_as_proxy=N`）
  - 注：curl `--noproxy` 访问 `1.1.1.1/cdn-cgi/trace` 超时；`api.ipify.org` 被重置；以 icanhazip 为准
- **对照**：代理报告 `./proxy_fp_REPORT_zh_latest.md`
- **方法**：无漏洞 payload / 无爆破 / 无凭证；仅 TCP connect、HTTP(S) curl、TLS DER、SSH banner

## 方法覆盖

| 方法 | 状态 | 说明 |
|------|------|------|
| direct_socket TCP | OK | 8 IP × 端口 80,443,22,21,8080,8000,8081,8989,8443,5432；timeout 3s |
| curl --noproxy HTTP/HTTPS + --resolve seed Host | OK | max-time 12；38 行 |
| TLS python ssl + cryptography DER | OK | 19 行；仅 C4 拿到证 |
| SSH banner direct_socket | OK | C1/C3/C4 首轮；C6a/C6b 补测成功 |
| egress_confirm | OK | 直连 `{EGRESS}` ≠ 代理 `{PROXY_EGRESS}` |

## 优先级目标：直连 TCP 摘要

| 标签 | IP | 开放端口（直连） | HTTP/TLS | SSH banner |
|------|-----|------------------|----------|------------|
| **C1** | 89.110.93.25 | **仅 :22** | :80 timeout；:443 refused；4 seed Host 同 | `OpenSSH_9.6p1 Ubuntu-3ubuntu13.14` |
| **C3** | 64.227.130.177 | **仅 :22** | :80/:443 **ConnectionRefused**（含 serviceupdate.dynns.com） | `OpenSSH_10.0p2 Ubuntu-5ubuntu5.4` |
| **C2** | 46.101.172.27 | **全闭/过滤** | :80/:443 timeout（含 windows-update-ws.servehttp.com） | 无 |
| **C6a** | 178.236.22.2 | **仅 :22** | :80/:443 refused/timeout（systeminfo/sysupdate） | `OpenSSH_9.6p1 …13.20`（补测） |
| **C6b** | 178.236.22.8 | **仅 :22** | :80/:443 refused/timeout（microsoft-update-manager） | `OpenSSH_9.6p1 …13.13`（补测） |
| **C5** | 37.113.72.176 | **全闭/过滤** | :80/:443 timeout（q1q.ddns.net） | 无 |
| **62.113** | 62.113.66.137 | **全闭/过滤** | :80/:443 timeout | 无 |
| **C4 对照** | 164.92.236.24 | **:21,:22,:80,:443** | **完整真实指纹**（见下） | `OpenSSH_9.6p1 …13.20` |

其它探测口（8080/8000/8081/8989/8443/5432）：优先级 IP **全部** closed_or_filtered（timeout 或 refused）。

## 新真实 HTTP/TLS 指纹？

**无。** 代理侧曾失败的 C1/C2/C3/C5/C6/62.113，直连路径仍未拿到任何真实 `Server` / title / 证书 CN·SAN·serial。

- 代理 502 可定性为 **clash 上游失败伪影**（非主机 Pingora）；直连证实主机层 **无监听或过滤** Web/TLS。
- SSH 仍活的主机（C1/C3/C6/C4）与代理 banner **一致**（C6 补丁号 .2=13.20 / .8=13.13 与代理报告一致）。

### C4 对照（直连复现，与代理一致）

- **HTTP :80 IP**：nginx 200，title=`Sorry, the website has been stopped`，body_sha256_4k=`c9d82237f2587968…`
- **HTTP Host / HTTPS**：nginx 200，title=`YY123 - Link Install APK GAME Online…`，body_sha256_4k=`aeaa17803ddd5e64…`
- **TLS**：CN/SAN=`microsoft-service-manager.serveftp.com`，issuer LE **YR2**，serial=`6B5461473928F8B21342A66078A5E275D13`，notAfter≈2027-01-13，TLSv1.3 / TLS_AES_256_GCM_SHA384
- **FTP :21**：TCP open（本跑未抓 banner；代理曾得 Pure-FTPd）
- **SSH**：`SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`

## 与代理对照要点（`compare_proxy_vs_direct.tsv`）

| IP | 代理 | 直连 | newly_yielded |
|----|------|------|---------------|
| C1/C2/C3/C5/C6/62.113 | PROXY_502 / TLS_FAIL | 真超时或 ConnectionRefused；无 Server/title/cert | **N** |
| C4 | 完整指纹 | 完整指纹一致 | CONTROL |
| SSH 活主机 | socks5 banner | 同 banner 族 | N（非 Web 新指纹） |

## 结论

1. **直连出站 IP = `{EGRESS}`**，与代理出站 `{PROXY_EGRESS}` **不同**（存在分流/直连路径）。
2. 优先级「代理 Web/TLS 失败」主机，**直连同样无应用层 HTTP/TLS 指纹** — 非仅代理问题；主机 Web 口未对外提供可采集内容（过滤/未监听/拒绝）。
3. **主机层存活信号**仍主要靠 SSH（C1/C3/C6/C4）；C2/C5/62.113 直连几乎全静默。
4. C4 对照证明直连采集管线正常。

## 产物

| 文件 | 说明 |
|------|------|
| `REPORT_zh.md` | 本报告 |
| `ports.tsv` | 直连 TCP |
| `http_fp.tsv` | HTTP(S)+seed Host |
| `tls.tsv` | 证书 / FAIL |
| `ssh.tsv` | banner（含 C6 补测） |
| `compare_proxy_vs_direct.tsv` | 代理 vs 直连 |
| `egress_ip.txt` / `meta.json` | 出站与元数据 |
| `raw/` | hdr/body/tls DER |

软链（盒内）：`direct_fp_REPORT_zh_latest.md` 等。
"""
(OUT / "REPORT_zh.md").write_text(report, encoding="utf-8")
print("REPORT written", OUT / "REPORT_zh.md")
print("egress", EGRESS)
