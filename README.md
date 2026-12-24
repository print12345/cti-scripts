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
