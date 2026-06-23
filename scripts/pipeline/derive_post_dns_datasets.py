#!/usr/bin/env python3
"""Derive paper-style intermediate CSVs from DNS/liveliness checked references."""

from __future__ import annotations

import argparse
import csv
import ipaddress
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import tldextract


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        return list(csv.DictReader(handle))


def write_rows(path: Path, headers: list[str], rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers)
        writer.writeheader()
        for row in rows:
            writer.writerow({header: row.get(header, "") for header in headers})


def write_single_column(path: Path, header: str, values: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow([header])
        for value in values:
            writer.writerow([value])


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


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


def domain_or_subdomain_key(value: str) -> str:
    host = host_from_value(value)
    if is_ip(host):
        return host
    extracted = tldextract.extract(host)
    if extracted.subdomain:
        return f"{extracted.subdomain}.{extracted.domain}.{extracted.suffix}"
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return host


def repo_from_path(path: str) -> str:
    if "./combine/" in path:
        return path.split("./combine/", 1)[1].split("/", 1)[0].replace("@", "/")
    if "/repo/" in path:
        return path.split("/repo/", 1)[1].split("/", 1)[0].replace("@", "/")
    parts = Path(path).parts
    return parts[-3] if len(parts) >= 3 else path


def starts_2xx(value: str) -> bool:
    return str(value).startswith("2")


def connection_timeout(value: str) -> bool:
    return value in {"Connection Error", "Timeout", "Unknown Error"}


def derive_for_tool(tool: str, input_path: Path, output_dir: Path) -> None:
    rows = read_rows(input_path)
    if not rows:
        return
    headers = list(rows[0].keys())
    value_col = "URL" if tool == "ansible" else "Value"
    path_col = "File Path" if tool == "ansible" else "Source URL"
    tool_dir = output_dir / tool

    unique_domain_rows: list[dict[str, str]] = []
    seen_domains: set[tuple[str, str]] = set()
    unique_url_rows: list[dict[str, str]] = []
    seen_urls: set[tuple[str, str]] = set()
    no_dns_domains: set[str] = set()
    domain_with_path: list[dict[str, str]] = []
    affected_hosts: set[str] = set()
    affected_hosts_with_path: list[dict[str, str]] = []
    inaccessible_candidates: set[str] = set()

    for row in rows:
        value = row.get(value_col, "").strip()
        if not value:
            continue
        repo = repo_from_path(row.get(path_col, ""))
        host_key = domain_or_subdomain_key(value)
        base_domain = host_key if is_ip(host_key) else tld_plus_one(value)

        if (repo, host_key) not in seen_domains:
            seen_domains.add((repo, host_key))
            unique_domain_rows.append(row)
        if (repo, value) not in seen_urls:
            seen_urls.add((repo, value))
            unique_url_rows.append(row)

        if row.get("is_ip", "").lower() == "yes":
            domain_value = host_from_value(value)
        else:
            domain_value = base_domain
        domain_with_path.append({path_col: row.get(path_col, ""), "Domain_or_IP": domain_value})

        if (
            row.get("is_ip", "").lower() == "no"
            and row.get("has_dns", "").lower() == "no"
            and row.get("has_any_dns_record", "").lower() == "no"
        ):
            no_dns_domains.add(base_domain)

        if not starts_2xx(row.get("url_status_code", "")) and not starts_2xx(row.get("domain_status_code", "")):
            affected_hosts.add(domain_value)
            affected_hosts_with_path.append({path_col: row.get(path_col, ""), "Domain_or_IP": domain_value})

        if connection_timeout(row.get("url_status_code", "")) or connection_timeout(row.get("domain_status_code", "")):
            inaccessible_candidates.add(domain_value)

    write_rows(tool_dir / "unique_domains.csv", headers, unique_domain_rows)
    write_rows(tool_dir / "unique_urls.csv", headers, unique_url_rows)
    write_single_column(tool_dir / "no_dns_domains.csv", "Domain", sorted(no_dns_domains))
    write_rows(tool_dir / "domains_with_path.csv", [path_col, "Domain_or_IP"], domain_with_path)
    write_single_column(tool_dir / "affected_hosts.csv", "Domain_or_IP", sorted(affected_hosts))
    write_rows(tool_dir / "affected_hosts_with_path.csv", [path_col, "Domain_or_IP"], affected_hosts_with_path)
    write_single_column(tool_dir / "inaccessible_scan_candidates.csv", "Domain_or_IP", sorted(inaccessible_candidates))

    counts = Counter(row["Domain_or_IP"] for row in domain_with_path)
    count_rows = [{"Domain": domain, "Count": str(count)} for domain, count in counts.most_common()]
    write_rows(tool_dir / "domain_occurrence_counts.csv", ["Domain", "Count"], count_rows)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ansible", type=Path, help="Checked Ansible CSV.")
    parser.add_argument("--puppet", type=Path, help="Checked Puppet CSV.")
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.ansible:
        derive_for_tool("ansible", args.ansible, args.output_dir)
    if args.puppet:
        derive_for_tool("puppet", args.puppet, args.output_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
