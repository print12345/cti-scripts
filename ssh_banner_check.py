#!/usr/bin/env python3
"""Collect SSH banners for passive infrastructure fingerprinting."""
import socket
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

def grab(host: str, port: int = 22, timeout: float = 4.0) -> tuple:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(256)
            banner = data.decode("utf-8", errors="replace").strip()
            return host, banner
    except Exception as e:
        return host, f"ERROR: {type(e).__name__}"

def main():
    if len(sys.argv) < 2:
        print("Usage: python ssh_banner_check.py <hosts.txt>")
        sys.exit(1)

    path = Path(sys.argv[1])
    if not path.exists():
        print(f"File not found: {path}")
        sys.exit(1)

    hosts = [h.strip() for h in path.read_text().splitlines()
             if h.strip() and not h.startswith("#")]

    print(f"Grabbing SSH banners from {len(hosts)} hosts (port 22)...\n")

    with ThreadPoolExecutor(max_workers=15) as executor:
        futures = {executor.submit(grab, h): h for h in hosts}
        for future in as_completed(futures):
            host, banner = future.result()
            print(f"{host:<30} {banner}")

if __name__ == "__main__":
    main()
