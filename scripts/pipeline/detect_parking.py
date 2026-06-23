#!/usr/bin/env python3
"""Detect parked domains from domain-with-path CSVs."""

from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

import dns.resolver


DNS_TYPES = ("A", "AAAA", "NS", "CNAME")


def read_patterns(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]


def wildcard_match(value: str, patterns: list[str]) -> str | None:
    for pattern in patterns:
        regex = "^" + re.escape(pattern).replace("%", ".*") + "$"
        if re.match(regex, value):
            return value
    return None


def resolve_records(domain: str, resolver: dns.resolver.Resolver) -> list[str]:
    records: list[str] = []
    for record_type in DNS_TYPES:
        try:
            answers = resolver.resolve(domain, record_type)
        except Exception:
            continue
        records.extend(answer.to_text().rstrip(".") for answer in answers)
    return records


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="CSV with Domain_or_IP and path columns.")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--resources", type=Path, default=Path("resources/parking"))
    parser.add_argument("--timeout", type=float, default=5.0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    services = set(read_patterns(args.resources / "parking_services.txt"))
    wildcard_patterns = read_patterns(args.resources / "extra.txt")
    ips = set(read_patterns(args.resources / "ip.txt"))
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ["8.8.8.8", "8.8.4.4"]
    resolver.timeout = args.timeout
    resolver.lifetime = args.timeout

    with args.input.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        headers = list(reader.fieldnames or [])
        rows = list(reader)

    output_headers = headers + ["records", "parking_domain_status", "parking_domain"]
    output: list[dict[str, str]] = []
    for row in rows:
        domain = row.get("Domain_or_IP", "").strip()
        records = resolve_records(domain, resolver)
        matched: list[str] = []
        for record in records:
            record_norm = record.rstrip(".")
            if record_norm in services or record_norm in ips:
                matched.append(record_norm)
            wildcard = wildcard_match(record_norm, wildcard_patterns)
            if wildcard:
                matched.append(wildcard)
        row["records"] = ",".join(records)
        row["parking_domain_status"] = "Y" if matched else "N"
        row["parking_domain"] = ",".join(sorted(set(matched)))
        output.append(row)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=output_headers)
        writer.writeheader()
        for row in output:
            writer.writerow({header: row.get(header, "") for header in output_headers})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
