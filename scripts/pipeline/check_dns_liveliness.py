#!/usr/bin/env python3
"""Add DNS and HTTP(S) liveliness columns to extracted remote references."""

from __future__ import annotations

import argparse
import asyncio
import csv
import ipaddress
from pathlib import Path
from urllib.parse import urlparse

import aiohttp
import dns.resolver
import tldextract


DNS_TYPES = ("A", "AAAA", "NS", "CNAME", "SOA", "TXT")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def host_from_value(value: str) -> str:
    value = value.strip().strip("'\"")
    parsed = urlparse(value)
    if parsed.hostname:
        return parsed.hostname
    return value.split("/", 1)[0]


def tld_plus_one(value: str) -> str:
    host = host_from_value(value)
    extracted = tldextract.extract(host)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return host


def dns_flags(host: str, resolver: dns.resolver.Resolver) -> tuple[str, str]:
    if is_ip(host):
        return "", ""
    has_a = False
    has_any = False
    for record_type in DNS_TYPES:
        try:
            answers = resolver.resolve(host, record_type)
        except Exception:
            continue
        if list(answers):
            has_any = True
            if record_type in {"A", "AAAA"}:
                has_a = True
    return ("Yes" if has_a else "No"), ("Yes" if has_any else "No")


async def fetch(session: aiohttp.ClientSession, url: str, timeout: float) -> tuple[str, str]:
    try:
        async with session.get(url, timeout=timeout, allow_redirects=True) as response:
            tls = "Yes" if str(response.url).startswith("https://") else "No"
            return str(response.status), tls
    except aiohttp.ClientSSLError:
        return "TLS Error", "No"
    except aiohttp.ClientConnectorError:
        return "Connection Error", "No"
    except asyncio.TimeoutError:
        return "Timeout", "No"
    except aiohttp.ClientError:
        return "Syntax Error", "No"
    except Exception:
        return "Unknown Error", "No"


async def check_http(session: aiohttp.ClientSession, value: str, timeout: float) -> tuple[str, str, str, str]:
    if value.startswith("http://") or value.startswith("https://"):
        candidates = [value]
    else:
        candidates = [f"https://{value}", f"http://{value}"]

    last_status = "Unknown Error"
    last_tls = "No"
    last_protocol = "https"
    for url in candidates:
        protocol = "https" if url.startswith("https://") else "http"
        status, tls = await fetch(session, url, timeout)
        last_status, last_tls, last_protocol = status, tls, protocol
        if status.isdigit() or status != "TLS Error":
            break
    accessible = "Yes" if last_status.isdigit() and 200 <= int(last_status) < 400 else "No"
    if last_protocol == "http":
        last_tls = "No"
    return last_protocol, last_status, last_tls, accessible


async def process_rows(rows: list[dict[str, str]], tool: str, timeout: float, concurrency: int) -> list[dict[str, str]]:
    resolver = dns.resolver.Resolver()
    resolver.nameservers = ["8.8.8.8", "8.8.4.4"]
    resolver.lifetime = timeout
    resolver.timeout = timeout
    semaphore = asyncio.Semaphore(concurrency)

    async with aiohttp.ClientSession(headers={"User-Agent": "codaspy-repro-artifact/1.0"}) as session:
        async def process(row: dict[str, str]) -> dict[str, str]:
            async with semaphore:
                value = row["URL"] if tool == "ansible" else row["Value"]
                host = row.get("extracted_url") or host_from_value(value)
                base_domain = row.get("tld+1") or tld_plus_one(value)
                ip_flag = "Yes" if is_ip(host) else "No"
                has_dns, has_any = dns_flags(host, resolver)
                domain_protocol, domain_status, domain_tls, domain_accessible = await check_http(session, base_domain, timeout)
                url_protocol, url_status, url_tls, url_accessible = await check_http(session, value, timeout)
                row.update(
                    {
                        "is_ip": ip_flag,
                        "has_dns": has_dns,
                        "has_any_dns_record": has_any,
                        "domain_http_https": domain_protocol,
                        "domain_status_code": domain_status,
                        "domain_tls_status": domain_tls,
                        "domain_accessible": domain_accessible,
                        "url_http_https": url_protocol,
                        "url_status_code": url_status,
                        "url_tls_status": url_tls,
                        "url_accessible": url_accessible,
                    }
                )
                if tool == "puppet":
                    row.setdefault("extracted_url", host)
                    row.setdefault("tld+1", base_domain)
                return row

        return await asyncio.gather(*(process(row) for row in rows))


def read_rows(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        return list(reader.fieldnames or []), list(reader)


def write_rows(path: Path, headers: list[str], rows: list[dict[str, str]]) -> None:
    extra = [
        "is_ip",
        "has_dns",
        "has_any_dns_record",
        "domain_http_https",
        "domain_status_code",
        "domain_tls_status",
        "domain_accessible",
        "url_http_https",
        "url_status_code",
        "url_tls_status",
        "url_accessible",
    ]
    final_headers = headers + [h for h in extra if h not in headers]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=final_headers)
        writer.writeheader()
        for row in rows:
            writer.writerow({header: row.get(header, "") for header in final_headers})


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tool", choices=("ansible", "puppet"), required=True)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--concurrency", type=int, default=50)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    headers, rows = read_rows(args.input)
    checked = asyncio.run(process_rows(rows, args.tool, args.timeout, args.concurrency))
    write_rows(args.output, headers, checked)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
