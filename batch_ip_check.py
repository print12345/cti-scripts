#!/usr/bin/env python3
"""Batch IP information checker using public APIs."""
import sys
import requests
import concurrent.futures
from pathlib import Path

def check_ip(ip: str) -> dict:
    try:
        r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=10)
        data = r.json()
        return {
            "ip": ip,
            "org": data.get("org", "N/A"),
            "city": data.get("city", "N/A"),
            "country": data.get("country", "N/A"),
            "asn": data.get("org", "N/A").split()[0] if data.get("org") else "N/A"
        }
    except Exception as e:
        return {"ip": ip, "error": str(e)}

def main():
    if len(sys.argv) < 2:
        print("Usage: python batch_ip_check.py <ips.txt>")
        sys.exit(1)

    ips = Path(sys.argv[1]).read_text().splitlines()
    ips = [ip.strip() for ip in ips if ip.strip() and not ip.startswith("#")]

    print(f"Checking {len(ips)} IPs...\n")
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        results = list(executor.map(check_ip, ips))

    for r in results:
        if "error" in r:
            print(f"{r['ip']}: ERROR - {r['error']}")
        else:
            print(f"{r['ip']:20} {r['country']:5} {r['city']:15} {r['org']}")

if __name__ == "__main__":
    main()
