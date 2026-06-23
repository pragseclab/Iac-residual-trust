#!/usr/bin/env python3
"""Detect domain typos against a supplied Tranco/top-domain list."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path


QWERTY_ADJACENT_KEYS = {
    "q": "12wa", "w": "23qeas", "e": "34wrsd", "r": "45etdf", "t": "56rygf",
    "y": "67tuhg", "u": "78yihj", "i": "89uojk", "o": "90ipkl", "p": "0ol",
    "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgvc", "g": "ftyhbv",
    "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop", "z": "asx",
    "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm",
    "m": "njk", "1": "2q", "2": "13wq", "3": "24ew", "4": "35re",
    "5": "46tr", "6": "57yt", "7": "68uy", "8": "79iu", "9": "80oi",
    "0": "9po",
}


def typo_variants(domain: str) -> set[tuple[str, str]]:
    domain = domain.lower()
    variants: set[tuple[str, str]] = set()
    for i in range(len(domain)):
        variants.add((domain[:i] + domain[i + 1 :], f"omit:{i}"))
    for i in range(len(domain) - 1):
        variants.add((domain[:i] + domain[i + 1] + domain[i] + domain[i + 2 :], f"swap:{i}"))
    for i, char in enumerate(domain):
        variants.add((domain[:i] + char + domain[i:], f"duplicate:{i}"))
        for adjacent in QWERTY_ADJACENT_KEYS.get(char, ""):
            variants.add((domain[:i] + adjacent + domain[i + 1 :], f"substitute:{i}:{char}->{adjacent}"))
    variants.discard((domain, ""))
    return variants


def read_tranco(path: Path, limit: int) -> dict[str, str]:
    generated: dict[str, str] = {}
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.reader(handle)
        for idx, row in enumerate(reader):
            if idx >= limit:
                break
            if not row:
                continue
            domain = row[1] if len(row) > 1 and row[0].isdigit() else row[0]
            domain = domain.strip().lower()
            for variant, typo_type in typo_variants(domain):
                generated.setdefault(variant, f"{domain}|{typo_type}")
    return generated


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domains", type=Path, required=True, help="CSV with Domain_or_IP and path columns.")
    parser.add_argument("--tranco", type=Path, required=True, help="Tranco/top domains CSV.")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=100000)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    variants = read_tranco(args.tranco, args.limit)
    with args.domains.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        headers = list(reader.fieldnames or [])
        rows = list(reader)

    output_headers = headers + ["Original", "Typo Type"]
    matches: list[dict[str, str]] = []
    for row in rows:
        domain = row.get("Domain_or_IP", "").strip().lower()
        if domain in variants:
            original, typo_type = variants[domain].split("|", 1)
            row["Original"] = original
            row["Typo Type"] = typo_type
            matches.append(row)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=output_headers)
        writer.writeheader()
        for row in matches:
            writer.writerow({header: row.get(header, "") for header in output_headers})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
