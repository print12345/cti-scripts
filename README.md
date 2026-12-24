# cti-scripts

Lightweight Cyber Threat Intelligence utilities for defensive research, OSINT, and infrastructure mapping.

Built for personal use and threat hunting workflows. All tools use public APIs or passive techniques only.

## Features

- **Batch IP enrichment** — ASN, location, and organization lookup
- **MalwareBazaar monitoring** — track recent samples with optional tag filtering
- **SSH banner collection** — fingerprint remote hosts for clustering
- **IOC extraction** — pull IPs, domains, and hashes from raw text
- **Certificate fingerprint helper** — query SHA256 thumbprints (placeholder for 360/Censys-style workflows)

## Installation

```bash
git clone https://github.com/print12345/cti-scripts.git
cd cti-scripts
pip install -r requirements.txt
```

## Usage examples

```bash
# IP batch check
python batch_ip_check.py examples/ips.txt

# Recent malware samples
python malwarebazaar_monitor.py --limit 10
python malwarebazaar_monitor.py --tag apt --limit 5

# SSH banners
python ssh_banner_check.py examples/hosts.txt

# Extract IOCs from a file
python ioc_extractor.py examples/sample_report.txt
```

## Project structure

```
cti-scripts/
├── batch_ip_check.py
├── malwarebazaar_monitor.py
├── ssh_banner_check.py
├── ioc_extractor.py
├── requirements.txt
├── examples/
│   ├── ips.txt
│   ├── hosts.txt
│   └── sample_report.txt
└── README.md
```

## Notes

- Respect rate limits on public APIs (ipinfo, MalwareBazaar).
- These scripts are for authorized research and defensive purposes only.
- No active exploitation or unauthorized scanning.

## Author

Threat intelligence tooling for personal research.

## Extended CTI Tooling

### `intel_query/` — Public Intel & Cyberspace Mapping (11 scripts)

| Script | Description | Key Configuration (Env Vars) |
|---|---|---|
| `intel_query/malwarebazaar_query.sh` | MalwareBazaar (abuse.ch) metadata query (hash/tag/recent/sig; no sample downloads) | `MB_API_KEY` or `MB_APIKEY_FILE` (default `./.abusech_apikey`), `MB_RAW_DIR` |
| `intel_query/threatfox_query.sh` | ThreatFox (abuse.ch) IOC/hash/malware/tag search | `TF_API_KEY` / `MB_API_KEY` or `TF_APIKEY_FILE`, `TF_RAW_DIR` |
| `intel_query/urlhaus_query.sh` | URLhaus (abuse.ch) URL/host/payload metadata lookup | `UH_API_KEY` / `MB_API_KEY` or `UH_APIKEY_FILE`, `UH_RAW_DIR` |
| `intel_query/public_intel_query.sh` | Unified dispatcher for `threatfox`, `urlhaus`, `urlscan`, `feodo`, `otx` | `CTI_ROOT`, `CTI_RAW_DIR`, `OTX_APIKEY_FILE` |
| `intel_query/public_intel_pivot.sh` | Cross-source IOC/hash metadata pivoting across Bazaar, ThreatFox, and URLhaus | `CTI_ROOT`, `CTI_RAW_DIR` |
| `intel_query/public_intel_batch_neighbors.sh` | Metadata-layer neighbor hunt for a SHA256 (time window, reporter, imphash/tlsh) | `CTI_ROOT`, `WATCH_ORGS_FILE`, `NEIGHBOR_DAYS`, `SIG_LIMIT` |
| `intel_query/public_intel_watch_recent.sh` | Monitor recent MalwareBazaar & ThreatFox entries against a watchlist | `WATCH_ORGS_FILE`, `ALERT_DIR`, `TF_DAYS` |
| `intel_query/free_ct_pdns_query.sh` | Free CT (`ctlogs.dev`) and passive DNS (`robtex`) domain lookup | CLI args: `<domain> [outdir]` |
| `intel_query/quake_query.py` | 360 Quake API read-only service search helper | `QUAKE_TOKEN` or `QUAKE_TOKEN_FILE`, `QUAKE_OUT_DIR` |
| `intel_query/run_threatbook.py` | ThreatBook IP/domain reputation cross-check with quota protection | `THREATBOOK_APIKEY` or `THREATBOOK_APIKEY_FILE`, `THREATBOOK_OUT_DIR`, `THREATBOOK_IOC_TSV` |
| `intel_query/build_deliverables.py` | Aggregate ThreatBook reputation findings into Markdown & Excel deliverables | `THREATBOOK_OUT_DIR`, `THREATBOOK_APIKEY` (optional leak check) |

### `infra_fingerprint/` — DoH, Liveness & Service Fingerprinting (10 scripts)

| Script | Description | Key Configuration (Env Vars / Args) |
|---|---|---|
| `infra_fingerprint/doh.sh` | Multi-provider DNS-over-HTTPS (Cloudflare / Google / AliDNS) batch resolver | CLI args: `<domains_file> [outdir] [record_type] [rounds]` |
| `infra_fingerprint/daily_check.sh` | Daily DoH A-record diffing and OpenSSL TLS certificate monitoring | `SEEDS_FILE`, `CERT_WATCH_DOMAIN`, `CERT_META_JSON` |
| `infra_fingerprint/light_probes.py` | Lightweight defensive TCP / HTTP / TLS probes | `PROBES_CONFIG` (JSON target config) |
| `infra_fingerprint/run_direct_fp.py` | Direct-egress (no-proxy) port, HTTP, SSH, and TLS fingerprinting | `FP_OUT_DIR`, `FP_TARGETS_JSON` |
| `infra_fingerprint/egress_ssh_retry.py` | Direct egress IP check and SSH banner collection | CLI args `<ip1> [ip2 ...]` or `SSH_TARGETS` |
| `infra_fingerprint/finalize_report.py` | Summarize direct-egress vs proxy fingerprint comparison reports | `FP_OUT_DIR`, `DIRECT_EGRESS_IP`, `PROXY_EGRESS_IP` |
| `infra_fingerprint/fp_scan.py` | Async port and HTTP/TLS service fingerprint scanner | `FP_OUT_DIR`, `FP_IPS_TSV`, `FP_TARGETS_JSON` |
| `infra_fingerprint/run_fp_v3.py` | Proxy-routed serial port banner, HTTPS header, and TLS certificate fingerprinting | `FP_OUT_DIR`, `FP_HTTP_PROXY`, `FP_SOCKS_HOST`, `FP_SOCKS_PORT`, `FP_TARGETS_JSON` |
| `infra_fingerprint/rebuild_tls.py` | Offline X.509 DER certificate parser for collected TLS captures | CLI arg `[out_dir]` or `FP_OUT_DIR` |
| `infra_fingerprint/run_retest.sh` | Batch seed-domain DoH and lightweight HTTP HEAD retest | `CTI_BASE_DIR`, `RETEST_OUT_DIR` |

### Security & Credentials

- Never commit `.apikey`, `.token`, or `.env` files. Pass credentials via environment variables (`MB_API_KEY`, `QUAKE_TOKEN`, `THREATBOOK_APIKEY`, etc.) or local `chmod 600` key files outside the repository.
