# FLAME repository analysis

Implementation specification for a GitHub-based source analysis module in Wokkah.

## Review documents

- [System architecture](docs/architecture.md)
- [API and data contract](docs/api-and-data.md)
- [Implementation and acceptance plan](docs/implementation-plan.md)

## Scope

Select a GitHub repository and revision, run compatible static analysis tools, consolidate findings while retaining scanner evidence, review results, and export text/CSV reports.

The initial release uses manual scans. PR triggers, GitHub checks, automatic builds, submodule traversal, Git LFS hydration, and cross-scan review carryover are deferred.

## Current status

Planning documents created. No application code has been implemented or verified. The destination repository and its existing stack must be identified before integration. GitHub App credentials and scanner availability must be configured before private-repository execution can be verified.

## Source and interpretation

Based on US10762211B2, “Source code diagnostic instrument”: https://patents.google.com/patent/US10762211B2/en

The patent describes configuration, multiple scanner execution, parsing, duplicate removal, and reporting. Repository selection, persisted history, interactive review, resumable events, and isolated workers are proposed product and engineering extensions. This specification does not establish patent licensing rights.
