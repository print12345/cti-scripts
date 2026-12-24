#!/usr/bin/env python3
"""Check direct egress IP (bypassing proxy env vars) and collect SSH banners."""
import os
import socket
import sys
import urllib.request

for k in list(os.environ):
    if "PROXY" in k.upper():
        os.environ[k] = ""
os.environ["NO_PROXY"] = "*"
os.environ["no_proxy"] = "*"


def get(url: str, timeout: int = 10) -> str:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")[:200]
    except Exception as e:
        return "ERR:" + type(e).__name__ + ":" + str(e)[:120]


def main() -> None:
    targets = sys.argv[1:] or [
        t.strip() for t in os.environ.get("SSH_TARGETS", "").split(",") if t.strip()
    ]
    print("ipify", get("https://api.ipify.org"))
    print("icanhaz", get("https://icanhazip.com"))
    if not targets:
        print("Usage: egress_ssh_retry.py <ip1> [ip2 ...]  (or set SSH_TARGETS=ip1,ip2)")
        return
    for ip in targets:
        try:
            s = socket.create_connection((ip, 22), 5)
            s.settimeout(5)
            d = s.recv(256)
            s.close()
            print("ssh", ip, d.decode("latin-1", "replace").strip()[:120])
        except Exception as e:
            print("ssh", ip, "FAIL", type(e).__name__, str(e)[:80])


if __name__ == "__main__":
    main()
