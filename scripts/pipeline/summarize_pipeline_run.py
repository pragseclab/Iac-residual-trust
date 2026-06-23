#!/usr/bin/env python3
"""Summarize freshly generated Ansible/Puppet remote-reference CSVs."""

from __future__ import annotations

import argparse
import csv
import ipaddress
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import tldextract


def csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        return list(csv.DictReader(handle))


def repo_from_path(path: str) -> str:
    for marker in ("./combine/", "/repo/"):
        if marker in path:
            tail = path.split(marker, 1)[1]
            return tail.split("/", 1)[0]
    parts = Path(path).parts
    return parts[-3] if len(parts) >= 3 else path


def host_from_value(value: str) -> str:
    parsed = urlparse(value)
    if parsed.hostname:
        return parsed.hostname
    return value.strip().split("/", 1)[0]


def tld_plus_one(value: str) -> str:
    host = host_from_value(value)
    extracted = tldextract.extract(host)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return host


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def bucket(status: str) -> str:
    if status.startswith("2"):
        return "2xx"
    if status.startswith("4"):
        return "4xx"
    if status.startswith("5"):
        return "5xx"
    if status in {"Connection Error", "Timeout", "TLS Error", "Unknown Error", "Syntax Error"}:
        return status
    return "other"


def summarize_tool(tool: str, rows: list[dict[str, str]]) -> list[tuple[str, str | int]]:
    if tool == "ansible":
        path_col, value_col = "File Path", "URL"
    else:
        path_col, value_col = "Source URL", "Value"

    repos = {repo_from_path(row[path_col]) for row in rows if row.get(path_col)}
    files = {row[path_col] for row in rows if row.get(path_col)}
    domains = {tld_plus_one(row[value_col]) for row in rows if row.get(value_col) and row.get("is_ip") != "Yes"}
    ips = {host_from_value(row[value_col]) for row in rows if row.get(value_col) and is_ip(host_from_value(row[value_col]))}
    dns = Counter((row.get("has_dns", ""), row.get("has_any_dns_record", ""), row.get("is_ip", "")) for row in rows)
    domain_status = Counter(bucket(row.get("domain_status_code", "")) for row in rows)
    url_status = Counter(bucket(row.get("url_status_code", "")) for row in rows)

    output: list[tuple[str, str | int]] = [
        (f"{tool}_remote_reference_rows", len(rows)),
        (f"{tool}_repos_with_remote_reference", len(repos)),
        (f"{tool}_files_with_remote_reference", len(files)),
        (f"{tool}_unique_domains", len(domains)),
        (f"{tool}_unique_ips", len(ips)),
        (f"{tool}_domain_has_dns_a_or_aaaa", dns[("Yes", "Yes", "No")]),
        (f"{tool}_domain_has_any_dns_only", dns[("No", "Yes", "No")]),
        (f"{tool}_domain_no_dns", dns[("No", "No", "No")]),
    ]
    for prefix, counts in (("domain", domain_status), ("url", url_status)):
        for key in ("2xx", "4xx", "5xx", "Connection Error", "Timeout", "TLS Error", "other"):
            output.append((f"{tool}_{prefix}_{key.lower().replace(' ', '_')}", counts[key]))
    return output


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ansible", type=Path, help="Checked Ansible CSV from check_dns_liveliness.py.")
    parser.add_argument("--puppet", type=Path, help="Checked Puppet CSV from check_dns_liveliness.py.")
    parser.add_argument("--output", type=Path, required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    rows: list[tuple[str, str | int]] = []
    if args.ansible:
        rows.extend(summarize_tool("ansible", csv_rows(args.ansible)))
    if args.puppet:
        rows.extend(summarize_tool("puppet", csv_rows(args.puppet)))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["metric", "value"])
        writer.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
