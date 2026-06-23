#!/usr/bin/env python3
"""Merge LLM placeholder classifications with domain occurrence counts."""

from __future__ import annotations

import argparse
import csv
from collections import Counter
from pathlib import Path


def read_counts(path: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.DictReader(handle):
            domain = (row.get("Domain") or row.get("domain") or "").strip()
            count = (row.get("Count") or row.get("count") or "0").strip()
            if domain:
                counts[domain] = int(float(count))
    return counts


def placeholder_words(response: str) -> list[str]:
    response = response.replace("Yes, ", "").strip().lower()
    return [word.strip() for word in response.split(", ") if word.strip()]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--classification", type=Path, required=True, help="CSV with domain,response columns.")
    parser.add_argument("--counts", type=Path, required=True, help="CSV with Domain,Count columns.")
    parser.add_argument("--output", type=Path, required=True, help="Merged placeholder_domain_counts-style CSV.")
    parser.add_argument("--word-counts-output", type=Path, help="Optional keyword frequency CSV.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    counts = read_counts(args.counts)
    rows: list[dict[str, str]] = []
    word_counts: Counter[str] = Counter()
    with args.classification.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            domain = (row.get("domain") or row.get("Domain") or "").strip()
            response = (row.get("response") or row.get("Response") or "").strip()
            if not domain or not response.lower().startswith("yes"):
                continue
            count = counts.get(domain, 0)
            rows.append({"domain": domain, "response": response, "count": str(count)})
            word_counts.update(placeholder_words(response))

    rows.sort(key=lambda row: int(row["count"]), reverse=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["domain", "response", "count"])
        writer.writeheader()
        writer.writerows(rows)

    if args.word_counts_output:
        args.word_counts_output.parent.mkdir(parents=True, exist_ok=True)
        with args.word_counts_output.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["keyword", "count"])
            writer.writerows(word_counts.most_common())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
