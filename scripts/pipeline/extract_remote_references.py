#!/usr/bin/env python3
"""Extract candidate remote references from local Ansible and Puppet repos.

This is the public, rerunnable version of the first stage of the paper
pipeline. It accepts directories of already-downloaded repositories and writes
CSV files whose core columns match the frozen paper data.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

import tldextract
import yaml


URL_RE = re.compile(r"(?i)\b(?:https?|git|ftp|s3)://[^\s'\"<>)\]}]+")
DOMAIN_RE = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b"
)
JINJA_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*(?:\|[^}]*)?\}\}")

REMOTE_PARAMETER_HINTS = {
    "archive",
    "baseurl",
    "checksum",
    "command",
    "config",
    "endpoint",
    "endpoint_url",
    "gpgkey",
    "host",
    "hostname",
    "image",
    "mirror",
    "repo",
    "repository",
    "server",
    "source",
    "src",
    "uri",
    "url",
}

LOCAL_VALUE_PARAMETERS = {
    "dest",
    "destination",
    "directory",
    "group",
    "mode",
    "name",
    "owner",
    "path",
    "state",
}


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_domain(value: str) -> bool:
    extracted = tldextract.extract(value)
    return bool(extracted.domain and extracted.suffix)


def tld_plus_one(value: str) -> str:
    host = host_from_value(value)
    extracted = tldextract.extract(host)
    if extracted.domain and extracted.suffix:
        return f"{extracted.domain}.{extracted.suffix}"
    return host


def host_from_value(value: str) -> str:
    value = value.strip().strip("'\"")
    parsed = urlparse(value)
    if parsed.hostname:
        return parsed.hostname
    if value.startswith("git@") and ":" in value:
        return value.split(":", 1)[0].split("@", 1)[1]
    return value.split("/", 1)[0]


def repo_token(path: Path, root: Path) -> str:
    rel = path.resolve().relative_to(root.resolve())
    if len(rel.parts) >= 2:
        return rel.parts[0]
    return root.name


def public_path(path: Path, root: Path) -> str:
    repo = repo_token(path, root)
    rel = path.resolve().relative_to(root.resolve())
    return f"./combine/{repo}/{'/'.join(rel.parts[1:])}" if len(rel.parts) > 1 else str(rel)


def iter_files(root: Path, suffixes: tuple[str, ...]) -> Iterable[Path]:
    for path in root.rglob("*"):
        if path.is_file() and path.suffix.lower() in suffixes:
            if ".git" not in path.parts:
                yield path


def flatten_yaml_scalars(value: Any, parent: str = "", grandparent: str = "") -> Iterable[tuple[str, str, str]]:
    if isinstance(value, dict):
        for key, child in value.items():
            key_s = str(key)
            yield from flatten_yaml_scalars(child, key_s, parent)
    elif isinstance(value, list):
        for child in value:
            yield from flatten_yaml_scalars(child, parent, grandparent)
    elif isinstance(value, (str, int, float)):
        parameter = parent or "list_item"
        task = grandparent or ""
        yield task, parameter, str(value).strip().strip("'\"")


def collect_repo_variables(repo_root: Path) -> dict[str, str]:
    variables: dict[str, str] = {}
    for path in iter_files(repo_root, (".yml", ".yaml")):
        if not any(part in {"vars", "defaults", "group_vars", "host_vars"} for part in path.parts):
            continue
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for key, value in data.items():
            if isinstance(value, (str, int, float)):
                variables[str(key)] = str(value)
    return variables


def replace_simple_jinja(value: str, variables: dict[str, str]) -> str:
    def repl(match: re.Match[str]) -> str:
        name = match.group(1).split(".", 1)[0]
        return variables.get(match.group(1), variables.get(name, match.group(0)))

    return JINJA_VAR_RE.sub(repl, value)


def candidate_values(value: str) -> list[str]:
    value = value.strip().strip(",")
    if not value:
        return []
    urls = URL_RE.findall(value)
    if urls:
        return [url.rstrip(".,;") for url in urls]
    if is_ip(value) or is_domain(value):
        return [value]
    domains = DOMAIN_RE.findall(value)
    return [domain.rstrip(".,;") for domain in domains]


def load_remote_parameters(path: Path | None) -> set[str] | None:
    if not path:
        return None
    params: set[str] = set()
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        for row in csv.DictReader(handle):
            value = row.get("parameter_name") or row.get("Parameter") or row.get("parameter")
            if value:
                params.add(value.strip().lower())
    return params


def extract_ansible(root: Path, output: Path, parameter_filter: set[str] | None) -> None:
    rows: list[list[str]] = []
    repo_vars: dict[str, dict[str, str]] = {}
    for path in iter_files(root, (".yml", ".yaml")):
        repo = repo_token(path, root)
        if repo not in repo_vars:
            repo_vars[repo] = collect_repo_variables(root / repo)
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        for task, parameter, raw_value in flatten_yaml_scalars(data):
            parameter_l = parameter.lower()
            if parameter_filter and parameter_l not in parameter_filter:
                if not any(hint in parameter_l for hint in REMOTE_PARAMETER_HINTS):
                    continue
            value = replace_simple_jinja(raw_value, repo_vars[repo])
            if parameter_l in LOCAL_VALUE_PARAMETERS and not URL_RE.search(value):
                continue
            for candidate in candidate_values(value):
                rows.append([public_path(path, root), task, parameter, candidate])

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["File Path", "Task", "Parameter", "URL"])
        writer.writerows(rows)


def puppet_ast(path: Path) -> Any | None:
    try:
        result = subprocess.run(
            ["puppet", "parser", "dump", "--format", "json", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return None


def scalar_strings(node: Any) -> Iterable[tuple[str, str]]:
    if isinstance(node, dict):
        items = list(node.items())
        for key, value in items:
            if isinstance(value, str):
                yield str(key), value
            else:
                yield from scalar_strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from scalar_strings(item)


def extract_puppet(root: Path, output: Path, use_puppet_parser: bool) -> None:
    rows: list[list[str]] = []
    seen: set[tuple[str, str]] = set()
    for path in iter_files(root, (".pp",)):
        pairs: list[tuple[str, str]] = []
        ast = puppet_ast(path) if use_puppet_parser else None
        if ast is not None:
            pairs.extend(scalar_strings(ast))
        if not pairs:
            text = path.read_text(encoding="utf-8", errors="ignore")
            for match in re.finditer(r"(?m)([A-Za-z_][A-Za-z0-9_]*)\s*=>\s*['\"]([^'\"]+)['\"]", text):
                pairs.append((match.group(1), match.group(2)))
            for value in URL_RE.findall(text):
                pairs.append(("raw_text", value))
        for attribute, value in pairs:
            for candidate in candidate_values(value):
                key = (str(path), candidate)
                if key in seen:
                    continue
                seen.add(key)
                host = host_from_value(candidate)
                rows.append([str(path), attribute, value, host, tld_plus_one(candidate)])

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Source URL", "Attribute", "Value", "extracted_url", "tld+1"])
        writer.writerows(rows)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ansible-root", type=Path, help="Directory containing downloaded Ansible repositories.")
    parser.add_argument("--puppet-root", type=Path, help="Directory containing downloaded Puppet repositories.")
    parser.add_argument("--output-dir", type=Path, default=Path("fresh_run"), help="Directory for generated CSVs.")
    parser.add_argument(
        "--ansible-parameters",
        type=Path,
        help="Optional CSV of Ansible remote-reference parameters, e.g. data/documentation/ansible_remote_reference_parameters.csv.",
    )
    parser.add_argument("--use-puppet-parser", action="store_true", help="Use `puppet parser dump` when available.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    parameter_filter = load_remote_parameters(args.ansible_parameters)
    if args.ansible_root:
        extract_ansible(args.ansible_root, args.output_dir / "ansible_remote_references_raw.csv", parameter_filter)
    if args.puppet_root:
        extract_puppet(args.puppet_root, args.output_dir / "puppet_remote_references_raw.csv", args.use_puppet_parser)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
