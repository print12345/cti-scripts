#!/usr/bin/env python3
"""Grab SSH banners for infrastructure fingerprinting."""
import socket
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

def grab_banner(host: str, port: int = 22, timeout: float = 5.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            return banner
    except Exception as e:
        return f"ERROR: {e}"

def main():
    if len(sys.argv) < 2:
        print("Usage: python ssh_banner_check.py <hosts.txt>")
        sys.exit(1)

    hosts = Path(sys.argv[1]).read_text().splitlines()
    hosts = [h.strip() for h in hosts if h.strip() and not h.startswith("#")]

    print(f"Scanning {len(hosts)} hosts on port 22...\n")
    with ThreadPoolExecutor(max_workers=20) as executor:
        results = list(executor.map(grab_banner, hosts))

    for host, banner in zip(hosts, results):
        print(f"{host:30} {banner}")

if __name__ == "__main__":
    main()
