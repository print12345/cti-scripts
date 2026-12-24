#!/usr/bin/env python3
"""Extract common IOCs (IP, domain, hash) from text files."""
import re
import sys
from pathlib import Path

PATTERNS = {
    "ip": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
}

def extract(text: str) -> dict:
    return {k: sorted(set(p.findall(text))) for k, p in PATTERNS.items()}

def main():
    if len(sys.argv) < 2:
        print("Usage: python ioc_extractor.py <file.txt>")
        sys.exit(1)

    path = Path(sys.argv[1])
    if not path.exists():
        print(f"File not found: {path}")
        sys.exit(1)

    text = path.read_text(errors="ignore")
    iocs = extract(text)

    for kind, items in iocs.items():
        if items:
            print(f"\n[{kind.upper()}] ({len(items)})")
            for item in items[:30]:
                print(f"  {item}")
            if len(items) > 30:
                print(f"  ... and {len(items)-30} more")

if __name__ == "__main__":
    main()
