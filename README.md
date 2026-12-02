# FLAME repository analysis

A working first release of a GitHub-based source analysis workspace for Wokkah, inspired by FLAME. Select a public GitHub repository/revision, run Cppcheck and Flawfinder, inspect saved findings and original evidence, record review decisions, and export text/CSV reports.

## Run locally

Requires Linux or WSL2, Python 3.12+, and a local Docker daemon accessible to the application user.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
docker build -f scanners.Dockerfile -t flame-scanners:local .
python -m flame
```

Open http://127.0.0.1:3000. The server binds to loopback by default. Run one process per data directory. No GitHub token is required for public repositories; unauthenticated GitHub API rate limits apply.

To listen beyond localhost, configure `FLAME_HOST` and `FLAME_ACCESS_TOKEN`. Remote binding without a token is refused by the entry point. Use TLS through an authenticated reverse proxy for remote use. All token holders share one owner's workspace; this is not a multi-tenant deployment.

## Verify

```sh
python -m unittest discover -s tests -v
node --check static/app.js
```

The optional real GitHub/Docker/browser check is documented in [Operations](docs/operations.md).

## Review documents

- [System architecture](docs/architecture.md)
- [API and data contract](docs/api-and-data.md)
- [Implementation and acceptance plan](docs/implementation-plan.md)
- [Operations and implemented API](docs/operations.md)

## Scope

Select a GitHub repository and revision, run compatible static analysis tools, consolidate findings while retaining scanner evidence, review results, and export text/CSV reports.

The initial release uses manual public-repository C/C++ scans. Private GitHub App access, Java tools, PR triggers, GitHub checks, automatic builds, submodule traversal, Git LFS hydration, and cross-scan review carryover are deferred. Finding consolidation merges exact equivalents within a scanner; cross-tool rule equivalence requires further validated mappings.

## Current status

Implemented as a standalone FastAPI application, SQLite-backed single-worker queue, Docker scanner runner, and dependency-free browser interface. This repository was empty, so there was no existing Wokkah application to integrate. The architecture and API design documents describe the broader intended system; [Operations](docs/operations.md) distinguishes the actual first-release API and limitations.

## Source and interpretation

Based on US10762211B2, “Source code diagnostic instrument”: https://patents.google.com/patent/US10762211B2/en

The patent describes configuration, multiple scanner execution, parsing, duplicate removal, and reporting. Repository selection, persisted history, interactive review, progress replay, and isolated workers are proposed product and engineering extensions.
