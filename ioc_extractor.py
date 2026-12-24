#!/usr/bin/env python3
"""Simple IOC extractor from text."""
import re
import sys
from pathlib import Path

IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")

def extract(text: str) -> dict:
    return {
        "ips": sorted(set(IP_RE.findall(text))),
        "domains": sorted(set(DOMAIN_RE.findall(text))),
        "hashes": sorted(set(HASH_RE.findall(text))),
    }

def main():
    if len(sys.argv) < 2:
        print("Usage: python ioc_extractor.py <file.txt>")
        sys.exit(1)

    text = Path(sys.argv[1]).read_text(errors="ignore")
    iocs = extract(text)

    print(f"IPs ({len(iocs['ips'])}):")
    for ip in iocs["ips"]:
        print(f"  {ip}")

    print(f"\nDomains ({len(iocs['domains'])}):")
    for d in iocs["domains"][:50]:  # limit output
        print(f"  {d}")

    print(f"\nHashes ({len(iocs['hashes'])}):")
    for h in iocs["hashes"]:
        print(f"  {h}")

if __name__ == "__main__":
    main()
