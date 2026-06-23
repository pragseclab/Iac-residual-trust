# Pipeline Scope

This artifact intentionally separates exact paper-number reproduction from a
fresh-run pipeline.

## Rerunnable Code Included

The public pipeline under `scripts/pipeline/` covers these stages:

- Local repository scanning for Ansible YAML files and Puppet `.pp` files.
- Extraction of candidate remote references.
- Simple Ansible variable substitution from common variable directories.
- Optional filtering with the frozen Ansible remote-reference parameter list.
- DNS checks for `A`, `AAAA`, `NS`, `CNAME`, `SOA`, and `TXT` records.
- HTTP(S) liveliness checks for both base domains and full remote references.
- Post-DNS derived datasets: per-repository unique domains and URLs, no-DNS domains, affected-host candidates, inaccessible-scan candidates, and domain occurrence counts.
- Aggregate summaries for repo/file/reference counts, DNS buckets, and liveliness status buckets.
- Registrar result filtering when users provide registrar output CSVs.
- Placeholder classification/count merging when users provide LLM classification CSVs.
- Parked-domain detection using the included parking service/DNS-record lists.
- Typo-domain matching when users provide the Tranco/top-domain input list.

These scripts replace the many hardcoded historical scripts in the original
working directories with a small CLI surface that can be run on new local
repository dumps.

## Frozen Or External Stages

The following stages are represented by frozen CSV outputs in `data/`, but they
are not fully rerun by the public pipeline:

- GitHub repository discovery and metadata collection.
- Historical DNS/HTTP observations used in the paper, unless users rerun at the original time/service state or use frozen checked CSVs.
- Live domain registrar checks for registerable domains. The artifact includes the registrar-result filtering step, not API-key-specific registrar clients.
- Manual impact labeling of sampled registerable domains.
- LLM-assisted placeholder-domain classification. The artifact includes the classification/count merge step.
- Tranco-list acquisition for the exact historical run. The artifact includes typo generation/matching from a supplied list.
- GLITCH execution and manual false-negative classification.

Users can rerun analogous analyses with fresh data, but time-varying network and service state means fresh results should be reported as a new run, not as an exact reproduction of the paper's 2023/2024 observations.
