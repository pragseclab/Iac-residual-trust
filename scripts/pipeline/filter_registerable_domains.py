#!/usr/bin/env python3
"""Filter registrar-result CSVs to domains reported available by any registrar."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path


TRUE_VALUES = {"true", "yes", "y", "available", "1"}
FALSE_VALUES = {"false", "no", "n", "unavailable", "0", ""}


def truthy(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in TRUE_VALUES:
        return True
    if normalized in FALSE_VALUES:
        return False
    return False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="Registrar result CSV.")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--domain-column",
        default="Domain",
        help="Domain column name. If absent, the first column is used.",
    )
    parser.add_argument(
        "--status-columns",
        nargs="*",
        help="Columns containing registrar availability booleans. Defaults to all non-domain columns.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    with args.input.open(newline="", encoding="utf-8", errors="replace") as handle:
        reader = csv.DictReader(handle)
        headers = list(reader.fieldnames or [])
        domain_column = args.domain_column if args.domain_column in headers else headers[0]
        status_columns = args.status_columns or [header for header in headers if header != domain_column]
        rows = [row for row in reader if any(truthy(row.get(column, "")) for column in status_columns)]

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers)
        writer.writeheader()
        writer.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
