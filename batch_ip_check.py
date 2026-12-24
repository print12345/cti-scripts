#!/usr/bin/env python3
"""Batch IP enrichment using ipinfo.io."""
import sys
import requests
import concurrent.futures
from pathlib import Path

def check_ip(ip: str) -> dict:
    try:
        r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=8)
        r.raise_for_status()
        data = r.json()
        org = data.get("org", "N/A")
        return {
            "ip": ip,
            "country": data.get("country", "N/A"),
            "city": data.get("city", "N/A"),
            "org": org,
            "asn": org.split()[0] if org and org != "N/A" else "N/A",
        }
    except Exception as e:
        return {"ip": ip, "error": str(e)}

def main():
    if len(sys.argv) < 2:
        print("Usage: python batch_ip_check.py <ips.txt>")
        sys.exit(1)

    path = Path(sys.argv[1])
    if not path.exists():
        print(f"File not found: {path}")
        sys.exit(1)

    ips = [line.strip() for line in path.read_text().splitlines()
           if line.strip() and not line.startswith("#")]

    print(f"Checking {len(ips)} IPs...\n")
    print(f"{'IP':<20} {'CC':<5} {'City':<15} {'ASN/Org'}")
    print("-" * 70)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        for r in executor.map(check_ip, ips):
            if "error" in r:
                print(f"{r['ip']:<20} ERROR: {r['error']}")
            else:
                print(f"{r['ip']:<20} {r['country']:<5} {r['city']:<15} {r['org']}")

if __name__ == "__main__":
    main()
