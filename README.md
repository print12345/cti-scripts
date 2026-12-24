# cti-scripts

Cyber Threat Intelligence utility scripts for OSINT, infrastructure mapping, and sample monitoring.

## Scripts

| Script | Purpose |
|--------|---------|
| `batch_ip_check.py` | Batch check IP addresses for ASN, location, and basic reputation via public APIs |
| `malwarebazaar_monitor.py` | Monitor recent MalwareBazaar samples (optional keyword filter) |
| `ssh_banner_check.py` | Grab SSH banners from a list of hosts for infrastructure clustering |
| `ioc_extractor.py` | Extract IPs, domains, and hashes from text/files |

## Quick start

```bash
pip install -r requirements.txt
python batch_ip_check.py ips.txt
python malwarebazaar_monitor.py --limit 20
```

These are lightweight tools built for personal research and defensive threat hunting. Use responsibly and respect rate limits.
