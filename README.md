# Reproduction

This artifact contains two related workflows for the paper:

1. A frozen-data workflow that reproduces the numbers reported in the paper.
2. A fresh-run pipeline that lets users run the same style of analysis on their own downloaded Ansible/Puppet repositories.

The paper-number workflow recomputes reported values from the included CSV files. It does not re-crawl GitHub, re-query DNS, call domain registrars, call LLM APIs, or rerun GLITCH. Those steps depend on external services and time-varying state, so their final processed outputs are frozen here.

## Layout

```text
data/
  affected_hosts/         Final combined host/domain sets used for aggregate affected-host counts
  documentation/          Ansible documentation crawl outputs
  remote_references/      Final Ansible/Puppet remote-reference health outputs
  inaccessible_hosts/     Unique inaccessible hosts after connection-error/timeout filtering
  registrable_domains/    Final expired/registerable-domain outputs
  placeholder/            Final placeholder-domain LLM classification counts
  typosquatting/          Final typosquatting match outputs
  parking/                Final parked-domain outputs
  popularity/             GitHub star bins and affected-repo sets for Figure 4 percentages
  glitch/                 Final GLITCH comparison outputs available in this artifact
scripts/
  pipeline/               Rerunnable pipeline for new local repo datasets
docs/
  PIPELINE_SCOPE.md        What is rerunnable, frozen, or external
resources/
  parking/                 Parking service/domain/IP match lists
```

## Paper Numbers

The per-stage processed outputs behind the paper's reported numbers are included as frozen CSVs under `data/`. The fresh-run pipeline below regenerates the same style of analysis from your own downloaded repository set.

## Run On Newly Downloaded Repositories

The fresh-run pipeline is intended for users who have their own local clone set. It produces current results for that clone set; it is not expected to match the paper exactly because DNS, HTTP status codes, domain registration status, parked-domain ownership, repository contents, and external tool versions change over time.

Install the optional pipeline dependencies:

```bash
python3 -m pip install -r requirements.txt
```

Expected input layout:

```text
/path/to/ansible_repos/
  owner1@repo1/
  owner2@repo2/
/path/to/puppet_repos/
  owner3@repo3/
```

Extract candidate remote references:

```bash
python3 scripts/pipeline/extract_remote_references.py \
  --ansible-root /path/to/ansible_repos \
  --puppet-root /path/to/puppet_repos \
  --ansible-parameters data/documentation/ansible_remote_reference_parameters.csv \
  --output-dir fresh_run
```

Add current DNS and HTTP(S) liveliness observations:

```bash
python3 scripts/pipeline/check_dns_liveliness.py \
  --tool ansible \
  --input fresh_run/ansible_remote_references_raw.csv \
  --output fresh_run/ansible_remote_references_checked.csv

python3 scripts/pipeline/check_dns_liveliness.py \
  --tool puppet \
  --input fresh_run/puppet_remote_references_raw.csv \
  --output fresh_run/puppet_remote_references_checked.csv
```

Derive the post-DNS intermediate files used by later analyses:

```bash
python3 scripts/pipeline/derive_post_dns_datasets.py \
  --ansible fresh_run/ansible_remote_references_checked.csv \
  --puppet fresh_run/puppet_remote_references_checked.csv \
  --output-dir fresh_run/derived
```

Summarize the fresh run:

```bash
python3 scripts/pipeline/summarize_pipeline_run.py \
  --ansible fresh_run/ansible_remote_references_checked.csv \
  --puppet fresh_run/puppet_remote_references_checked.csv \
  --output fresh_run/summary.csv
```

Optional downstream steps are also provided when the required external inputs are available:

```bash
# Registrar API outputs -> registerable domains.
python3 scripts/pipeline/filter_registerable_domains.py \
  --input fresh_run/registrar_results.csv \
  --output fresh_run/registerable_domains.csv

# ChatGPT/LLM placeholder classifications + occurrence counts -> Table 6-style counts.
python3 scripts/pipeline/merge_placeholder_classification.py \
  --classification fresh_run/placeholder_classification.csv \
  --counts fresh_run/derived/ansible/domain_occurrence_counts.csv \
  --output fresh_run/placeholder_domain_counts.csv \
  --word-counts-output fresh_run/placeholder_keyword_counts.csv

# Domain-with-path CSV -> parked-domain matches using resources/parking/.
python3 scripts/pipeline/detect_parking.py \
  --input fresh_run/derived/ansible/domains_with_path.csv \
  --output fresh_run/ansible_parking_matches.csv

# Domain-with-path CSV + a supplied Tranco CSV -> typo matches.
python3 scripts/pipeline/detect_typosquatting.py \
  --domains fresh_run/derived/ansible/domains_with_path.csv \
  --tranco /path/to/top-1m.csv \
  --limit 100000 \
  --output fresh_run/ansible_typosquatting_matches.csv
```

See `docs/PIPELINE_SCOPE.md` for the scope of the fresh-run pipeline.
