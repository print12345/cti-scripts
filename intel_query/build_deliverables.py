#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations
import csv
import os
import re
from pathlib import Path
from openpyxl import Workbook
from openpyxl.styles import Font, Alignment, PatternFill, Border, Side
from openpyxl.utils import get_column_letter

BASE = Path(os.environ.get("THREATBOOK_OUT_DIR", "./threatbook_out"))
_kf = Path(os.environ.get("THREATBOOK_APIKEY_FILE", str(BASE / ".apikey")))
APIKEY = os.environ.get("THREATBOOK_APIKEY", "").strip() or (_kf.read_text().strip() if _kf.is_file() else "")
FINDINGS = list(csv.DictReader(open(BASE / "findings.tsv", encoding="utf-8"), delimiter="\t"))
LOG = list(csv.DictReader(open(BASE / "queries_run.tsv", encoding="utf-8"), delimiter="\t"))

seeds_ip = [r for r in FINDINGS if r["type"] == "ip" and r["grade_or_severity"] == "CONFIRMED_SEED"]
seeds_dom = [r for r in FINDINGS if r["type"] == "domain" and r["grade_or_severity"] == "CONFIRMED_SEED"]
weak = [r for r in FINDINGS if r["grade_or_severity"] == "HYPOTHESIS_WEAK"]

mal_dom = [r for r in seeds_dom if r["is_malicious_hint"].lower() == "true" or r["threatbook_severity"] in ("高", "危急", "严重")]
clean_dom = [r for r in seeds_dom if r not in mal_dom]
mal_ip = [r for r in seeds_ip if r["is_malicious_hint"].lower() == "true"]
weak_mal = [r for r in weak if r["is_malicious_hint"].lower() == "true" or r["threatbook_severity"] in ("高", "危急", "严重")]

# endpoints used
endpoints = sorted({r["api_endpoint"] for r in FINDINGS if r["api_endpoint"]})
raw_n = len(list((BASE / "raw").glob("*.json")))

report = f"""# UAT-6275 / Silent Lynx — 微步（ThreatBook）防御性信誉交叉验证报告

- **日期**：2026-10-21（Asia/Shanghai）
- **范围**：只读 ThreatBook API（`ip_reputation` / `scene/dns`，恶意域名辅以 `domain/query` 富化）；无 exploit / 无主动入侵
- **对象**：`alive_iocs_extracted.tsv` 存活 IOC（22 IP + 9 domain）+ Quake HYPOTHESIS 弱域名抽查 5 个
- **凭证**：仅存于 `threatbook/.apikey`（chmod 600），**未**写入本报告、findings.tsv 或 xlsx

## 1. 执行摘要

| 项 | 结果 |
|---|---|
| 存活 IP 查询 | **22/22**（`v3/scene/ip_reputation`） |
| 存活域名查询 | **9/9**（`v3/scene/dns`；其中 8 个恶意域名追加 `v3/domain/query`） |
| 弱域名抽查 | **5/5**（`v3/scene/dns`） |
| 额度中断 | 否 |
| raw JSON | {raw_n} 个文件 → `threatbook/raw/` |
| **微步是否标注 Silent Lynx / UAT-6275 / APT 团伙名** | **否**（全量 raw 无匹配） |
| 种子域名判恶意（severity=高 / is_malicious=true） | **{len(mal_dom)}/9** |
| 种子 IP 判恶意 | **{len(mal_ip)}/22**（均为非 APT 类标签） |
| 与 Quake「无强特征新发现」 | **一致**（弱域名抽查未产出可升格 PIVOT 的团伙级标签） |

**结论（CTI）**：微步对 **DDNS 伪装更新类种子域名** 普遍给出 **远控 + 动态域名 + 恶意软件** 情报（severity=高），与 UAT-6275/Silent Lynx 公开基础设施叙事方向一致，但 **未出现「Silent Lynx / UAT-6275 / APT-xxx」命名标签**。对应 **宿主 IP 绝大多数为「无威胁」**（含关键 C4 `164.92.236.24`），体现「域名情报先行、共享 VPS IP 信誉滞后/被稀释」的常见模式。Quake 同主机弱域名抽查中仅 `corehost.ddns.net` 被标远控，属 DDNS 通用噪声倾向，**不升格为 PIVOT_NEW**，与 Quake 报告「无强特征新发现」一致。

## 2. 微步 vs 团伙归因（关键问题）

| 问题 | 答案 |
|---|---|
| 是否把某种子标为恶意？ | **是（域名侧）**：8/9 种子域名 severity=高、`is_malicious=true`，judgments 含 **远控**（及动态域名）；`microsoft-update-manager.serveftp.com` 例外，仅「动态域名 / 无威胁」 |
| 是否标注 APT / Silent Lynx / UAT-6275 / 相关团伙名？ | **否**。全量 raw JSON 检索无 `Silent Lynx`、`UAT-6275`、`APT-*` 等团伙字符串；`intel_types` 仅见 `远控` / `动态域名` / `恶意软件` |
| C4 对照 | 域名 `microsoft-service-manager.serveftp.com`：**高 / 远控**，关联样本木马 ReverseShell；IP `164.92.236.24`：**无威胁**（`update_time` 为 epoch 占位，置信度低） |
| 与 Quake | Quake：**无 PIVOT_NEW**；微步：确认多种子域名已在威胁情报中标远控，但 **未给出可拓线的新实体或团伙别名** → 防御上继续盯种子域名/证书，勿因同主机弱域名单独封锁 |

## 3. 存活 IOC 结果摘要

### 3.1 域名（9）

| 域名 | 微步严重级 | 恶意 | 主要判定 | 当前 IP（富化） |
|---|---|---|---|---|
"""

for r in seeds_dom:
    cur = ""
    m = re.search(r"cur_ips=([^;|]+)", r["evidence_summary"] or "")
    if m:
        cur = m.group(1).strip()
    report += f"| `{r['value']}` | {r['threatbook_severity'] or '-'} | {r['is_malicious_hint']} | {r['judgments'] or '-'} | {cur or '-'} |\n"

report += f"""
**例外说明**：`microsoft-update-manager.serveftp.com` 在 `scene/dns` 为无威胁+动态域名，故未触发 `domain/query` 富化；与同家族其它 serveftp/servehttp/dynns 种子形成反差，建议继续 DNS/证书监控，勿因微步单点「无威胁」撤控。

### 3.2 IP（22）

恶意/有威胁标签的 IP：

| IP | 严重级 | 恶意 | 判定 | ASN/ISP | 国家 |
|---|---|---|---|---|---|
"""

notable_ips = [r for r in seeds_ip if r["is_malicious_hint"].lower() == "true" or r["judgments"] or r["threatbook_severity"] not in ("无威胁", "")]
if not notable_ips:
    report += "| （无） | | | | | |\n"
else:
    for r in notable_ips:
        if r["is_malicious_hint"].lower() == "true" or r["judgments"]:
            report += f"| `{r['value']}` | {r['threatbook_severity']} | {r['is_malicious_hint']} | {r['judgments'] or '-'} | {r['asn_or_isp']} | {r['country']} |\n"

report += f"""
其余 {len(seeds_ip) - len([r for r in seeds_ip if r['is_malicious_hint'].lower()=='true' or r['judgments']])} 个种子 IP 均为 **severity=无威胁 / is_malicious=false**（含 C1 `89.110.93.25`、C4 `164.92.236.24`、MTS `178.236.22.2/.8`、FP001 `154.205.145.179/20` 等）。完整字段见 `findings.tsv`。

**解读**：IP 层「无威胁」**不能**否定域名层远控结论——共享云主机（DigitalOcean / VDSINA / MTS / Light Node）信誉常被良性租户稀释；封锁策略应以 **域名 + 证书 + 直连指纹** 为主，IP 需结合端口/证书上下文。

## 4. Quake HYPOTHESIS 弱域名抽查（5）

优先覆盖不同宿主风格；每个最多 5 个以免耗尽额度。

| 域名 | 微步严重级 | 恶意 | 判定 | 处置建议 |
|---|---|---|---|---|
"""

for r in weak:
    advice = "保持观察，不升格 IOC"
    if r["value"] == "corehost.ddns.net" and r["is_malicious_hint"].lower() == "true":
        advice = "DDNS 通用远控噪声倾向；无 Silent Lynx 标签；**不升格 PIVOT**（与 Quake 弱关联一致）"
    report += f"| `{r['value']}` | {r['threatbook_severity']} | {r['is_malicious_hint']} | {r['judgments'] or '-'} | {advice} |\n"

report += f"""
未抽查的 Quake 弱域名（`anonymisation.misspompadour.xyz`、`arkthor.com`、`costume.orgnot.com`、`favorite.booksuff.nl`、`monitoring.finfactory.one`、`ntp.chrony-sync.com`、`www.*` 等）按同逻辑默认噪声，除非出现与种子相同的证书 serial / YY123+serveftp / 伪装更新 CN。

## 5. API 与覆盖

| 接口 | 用途 | 结果 |
|---|---|---|
| `GET /v3/scene/ip_reputation` | IP 信誉（主） | 22/22 成功 |
| `GET /v3/scene/dns` | 域名场景信誉（主） | 9 种子 + 5 弱 成功 |
| `GET /v3/domain/query` | 恶意域名富化（样本/情报） | 8 个高危种子域名 |
| `GET /v3/scene/domain_reputation` | 探测 | response_code=-2 Invalid Api method（弃用） |
| `GET /v3/query/domain` | 探测 | Invalid Api method（弃用） |
| 限速 | ≥0.3s/次 | 已遵守；未触发额度不足 |

查询日志：`queries_run.tsv`（{len(LOG)} 行）。

## 6. 与既有证据的一致性

| 来源 | 结论 | 微步对照 |
|---|---|---|
| 直连指纹 C4 | `164.92.236.24` + CN=`microsoft-service-manager.serveftp.com` + YY123 + LE | 域名高危远控 + ReverseShell 样本；IP 仍无威胁 → **域名侧交叉验证通过，IP 侧不矛盾（稀释）** |
| Quake 报告 | 无 PIVOT_NEW；弱同主机域名不升格 | 弱域名抽查无团伙标签；`corehost.ddns.net` 远控不升格 → **一致** |
| 公开归因 UAT-6275/Silent Lynx | 外部报告命名 | 微步 API **未回传该命名**；仅行为类标签（远控等） |

## 7. 防御建议（只读 CTI）

1. **优先以种子域名做 DNS/HTTP 阻断与狩猎**（8 个微步高危远控域名 + 继续观察 `microsoft-update-manager.serveftp.com`）。
2. **IP 阻断需谨慎**：微步对多数种子 IP 标无威胁；若封锁，应按「当前解析 + 证书 serial `06B5461473928F8B21342A66078A5E275D13` + 直连指纹」成组处置，避免误伤同 VPS 邻居。
3. **勿因 Quake 同主机弱域名或微步对 `corehost.ddns.net` 的远控标签单独扩 IOC**。
4. 微步无 Silent Lynx 命名 ≠ 否定公开归因；可将本结果作为「第三方信誉支持远控判定」的旁证写入内部工单。

## 8. 交付文件

| 文件 | 说明 |
|---|---|
| `REPORT_zh.md` | 本报告 |
| `findings.tsv` | 全量交叉验证结果（含弱域名） |
| `queries_run.tsv` | API 调用日志 |
| `UAT6275_微步交叉验证_20261021.xlsx` | 存活IOC结果 / 弱域名抽查 / 说明 |
| `raw/*.json` | 原始响应（**不含** `.apikey` 内容拷贝进报告） |

---
*Token/API Key 仅存于 `threatbook/.apikey`，未写入本报告或 xlsx。*
"""

(BASE / "REPORT_zh.md").write_text(report, encoding="utf-8")
if APIKEY:
    assert APIKEY not in report

# --- xlsx ---
wb = Workbook()
thin = Border(
    left=Side(style="thin", color="CCCCCC"),
    right=Side(style="thin", color="CCCCCC"),
    top=Side(style="thin", color="CCCCCC"),
    bottom=Side(style="thin", color="CCCCCC"),
)
header_fill = PatternFill("solid", fgColor="1F4E79")
header_font = Font(color="FFFFFF", bold=True, name="Microsoft YaHei")
wrap = Alignment(wrap_text=True, vertical="top")
mal_fill = PatternFill("solid", fgColor="FCE4D6")
ok_fill = PatternFill("solid", fgColor="E2EFDA")
weak_fill = PatternFill("solid", fgColor="FFF2CC")


def style_header(ws, ncols):
    for c in range(1, ncols + 1):
        cell = ws.cell(1, c)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(wrap_text=True, vertical="center", horizontal="center")
        cell.border = thin


def autosize(ws, widths):
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w


def write_sheet(ws, rows, title_note=None):
    headers = [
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
    for j, h in enumerate(headers, 1):
        ws.cell(1, j, h)
    style_header(ws, len(headers))
    for i, r in enumerate(rows, 2):
        for j, h in enumerate(headers, 1):
            cell = ws.cell(i, j, r.get(h, ""))
            cell.alignment = wrap
            cell.border = thin
            cell.font = Font(name="Microsoft YaHei", size=10)
        mal = str(r.get("is_malicious_hint", "")).lower() == "true" or r.get("threatbook_severity") in ("高", "危急", "严重", "中")
        fill = mal_fill if mal else ok_fill
        if r.get("grade_or_severity") == "HYPOTHESIS_WEAK":
            fill = weak_fill if not mal else mal_fill
        for j in range(1, len(headers) + 1):
            ws.cell(i, j).fill = fill
    autosize(ws, [16, 8, 48, 12, 18, 22, 10, 12, 36, 10, 60, 28])
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:L{len(rows)+1}"


ws1 = wb.active
ws1.title = "存活IOC结果"
write_sheet(ws1, seeds_ip + seeds_dom)

ws2 = wb.create_sheet("弱域名抽查")
write_sheet(ws2, weak)

ws3 = wb.create_sheet("说明")
ws3["A1"] = "UAT-6275 微步（ThreatBook）防御性信誉交叉验证 — 说明"
ws3["A1"].font = Font(bold=True, size=14, name="Microsoft YaHei")
notes = [
    "",
    "日期：2026-10-21（Asia/Shanghai）",
    "性质：只读信誉查询；无 exploit / 无主动扫描入侵。",
    "API Key：仅存 threatbook/.apikey，未写入本工作簿任何单元格。",
    "",
    f"覆盖：存活 IP {len(seeds_ip)}/22；存活域名 {len(seeds_dom)}/9；弱域名抽查 {len(weak)}/5。",
    f"种子域名微步高危/恶意：{len(mal_dom)}/9；种子 IP 恶意：{len(mal_ip)}/22。",
    "团伙命名：全量 API 响应中未出现 Silent Lynx / UAT-6275 / APT 团伙名字段。",
    "与 Quake：无强特征新发现 — 一致；弱域名不升格 PIVOT。",
    "",
    "主接口：v3/scene/ip_reputation（IP）；v3/scene/dns（域名）；恶意域名富化 v3/domain/query。",
    "探测失败已弃用：v3/scene/domain_reputation、v3/query/domain（Invalid Api method）。",
    "",
    "颜色：橙色≈微步恶意/中高威胁；绿色≈无威胁；黄色底=弱域名抽查行。",
    "详细叙述见 REPORT_zh.md；原始 JSON 见 raw/。",
    "",
    "关键对照：microsoft-service-manager.serveftp.com = 高/远控；宿主 164.92.236.24 = 无威胁（共享云稀释）。",
    "例外：microsoft-update-manager.serveftp.com = 无威胁+动态域名（同家族其它域名多为高/远控）。",
    "弱域名 corehost.ddns.net = 高/远控，按 DDNS 噪声处理，不升格。",
]
for i, line in enumerate(notes, 2):
    ws3.cell(i, 1, line).font = Font(name="Microsoft YaHei", size=11)
    ws3.cell(i, 1).alignment = wrap
ws3.column_dimensions["A"].width = 110

xlsx_path = BASE / "UAT6275_微步交叉验证_20261021.xlsx"
wb.save(xlsx_path)

# final leak scan on deliverables
for p in [BASE / "REPORT_zh.md", BASE / "findings.tsv", BASE / "queries_run.tsv", xlsx_path]:
    data = p.read_bytes()
    if APIKEY and APIKEY.encode() in data:
        raise SystemExit(f"LEAK in {p}")
print("OK report", BASE / "REPORT_zh.md")
print("OK xlsx", xlsx_path, "size", xlsx_path.stat().st_size)
print("mal_dom", len(mal_dom), "mal_ip", len(mal_ip), "weak_mal", [r["value"] for r in weak_mal])
