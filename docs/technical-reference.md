# FLAME technical reference

For installation and daily use, start with the [README](../README.md). This is the single reference for developers and administrators. It consolidates the previous architecture, API, operations, scanner catalog, and implementation-plan documents.

[Architecture](#architecture) · [Scanners](#scanners) · [API and data](#api-and-data) · [Operations](#operations) · [Verification](#verification) · [Roadmap](#roadmap)

## Architecture

The current application is standalone: a vanilla HTML/CSS/JavaScript interface, FastAPI backend, SQLite persistence, one background worker, and a local Docker daemon. It has not yet been integrated with a separate Wokkah application.

### Pipeline overview

[![Five-stage FLAME pipeline: select a repository, prepare an exact revision, inspect it with compatible scanners, organize findings, and review or export results. SQLite saves jobs, progress, findings and reviews; local files preserve raw output.](assets/architecture/overview.png)](assets/architecture/overview.png)

[Open overview at full size](assets/architecture/overview.png) · [Download or inspect the editable HTML](assets/architecture/overview.html)

Read the overview from left to right:

1. **Select your code:** the HTML/CSS/JavaScript interface accepts the public GitHub repository, revision, directory, language, and scanners.
2. **Prepare the scan:** FastAPI validates the request, SQLite saves the queued job, and the Python worker downloads an exact commit using the GitHub API and HTTPX.
3. **Inspect the code:** Docker runs the selected language-compatible tools—Cppcheck/Flawfinder for C/C++, Bandit for Python, or ShellCheck for shell scripts—in restricted containers.
4. **Organize findings:** Python parses XML, CSV, or JSON into a common format, consolidates exact duplicates within a scanner, and retains original evidence.
5. **Review and export:** users filter findings, open the exact source revision, save review decisions, and download text/CSV reports.

The saved-data row supports the workflow throughout: SQLite holds queue/history/progress/findings/reviews, while local files retain raw scanner stdout/stderr. Solid arrows show the processing flow; dashed arrows show saved-data interactions.

### Component architecture

[![Detailed FLAME architecture grouped into configure, prepare, inspect, organize, and review/export. The browser calls FastAPI; a SQLite queue feeds a Python worker; GitHub source snapshots reach restricted Docker scanners; parsers and consolidation save findings; review and reporting use the API and saved data.](assets/architecture/detailed.png)](assets/architecture/detailed.png)

[Open detailed diagram at full size](assets/architecture/detailed.png) · [Download or inspect the editable HTML](assets/architecture/detailed.html)

The detailed view expands the same five stages into their implementation components. **Web interface** and **Review interface** are screens in the same browser application. The **Job queue** and **SQLite database** use the same database file; they are shown separately to distinguish pending work from saved analysis. The **Docker sandbox** represents a separate restricted container for each selected tool. Raw outputs are saved independently of the normalized findings so reviewers can inspect what a scanner actually reported.

Both diagrams are adapted from the supplied `Overview-html.zip` and `Detailed architecture-html.zip` exports. Their layout is preserved; labels are updated for the current C/C++/Python/shell support, four scanners, and JSON parsing. The HTML copies are static and do not require the exports' React or component runtime files. PNG previews display directly on GitHub; the full-size links preserve readable detail without adding more documentation pages.

A scan follows **queued → preparing → running → processing → completed / partial / failed**. Active work can enter cancelling → cancelled. Completed means all selected tools executed and parsed without reported processing errors; it is not a claim that the source is vulnerability-free. Partial results preserve usable findings and identify incomplete coverage. Cancelled runs do not expose partially consolidated findings.

The worker resolves the requested branch/tag/ref during preparation and records its exact commit SHA. Both the source snapshot and GitHub finding links use that SHA. A validation request is advisory; submit the validated SHA as revision if that exact revision is required. Running configurations are immutable; repeating a scan creates a new job.

| Implementation area | Responsibility |
| --- | --- |
| `flame/app.py` | Input validation, access checks, API, static interface |
| `flame/github.py` | Public GitHub metadata, revision resolution, bounded archive extraction |
| `flame/store.py` | SQLite scan snapshots, persistent queue, idempotency, sequenced events |
| `flame/worker.py` | Scan lifecycle, processing, cancellation, cleanup, restart recovery |
| `flame/runner.py` | Scanner registry, image capabilities, container execution and limits |
| `flame/findings.py` | Output parsers, conservative consolidation, text/CSV export |
| `scanner-support/` | Trusted Bandit configuration/version and ShellCheck directory wrapper |
| `static/` | Configuration, history, progress, findings, review, reports |

### Execution boundaries

- Public GitHub repositories only. The application does not inherit host GitHub credentials.
- Source is downloaded as an archive; no repository hooks, builds, scripts, submodule recursion, or LFS hydration are performed.
- Archive limits: 50 MiB downloaded, 100 MiB extracted file data, 20,000 entries. Traversal paths, links, and special files are rejected. Repositories containing symlinks are currently unsupported.
- Each scanner runs as a non-root user with no network, a read-only source mount/filesystem, no capabilities, and no new privileges. Limits: 512 MiB memory, one CPU, 64 processes, 64 MiB temporary storage, 180 seconds per tool, and bounded stdout/stderr (8 MiB combined threshold; retained streams are individually truncated to 8 MiB after an output-limit failure).
- The worker needs local Docker access. Containers do not receive the Docker socket or GitHub credentials. The Docker daemon must see the same absolute source paths as the application.

## Scanners

The four integrated tools run locally without scanner subscriptions or API keys. Local compute, storage, cloud hosting if used, and [Docker Desktop subscription terms](https://docs.docker.com/subscription/) are separate considerations.

| Tool and source | Language | Focus | Upstream license | Installation |
| --- | --- | --- | --- | --- |
| [Cppcheck](https://github.com/danmar/cppcheck) | C/C++ | Programming errors and suspicious behavior | GPL-3.0 | Debian Bookworm package |
| [Flawfinder](https://github.com/david-a-wheeler/flawfinder) | C/C++ | Potentially unsafe functions and patterns | GPL-2.0-or-later | Debian Bookworm package |
| [Bandit](https://github.com/PyCQA/bandit) | Python | Common Python security issues | Apache-2.0 | Pinned to 1.9.4 in `scanner-support/requirements.txt` |
| [ShellCheck](https://github.com/koalaman/shellcheck) | Shell | Syntax, quoting, and scripting mistakes | GPL-3.0 | Debian Bookworm package |

The table identifies upstream tool licenses, not a project license. Debian notices remain under `/usr/share/doc` in the image; Bandit notices/metadata are in its `/opt/bandit` environment. Preserve applicable notices and consult the actual license files when redistributing software/images. No repository license was selected on the owner's behalf.

### Selection and scope

Default mode selects tools matching the chosen language. Custom mode rejects incompatible tool IDs. `/api/tools` probes actual commands in the resolved image, so an old image does not advertise newly added tools. Rebuild `scanners.Dockerfile` after scanner updates; recorded image IDs and reported versions identify the environment used for each run. Distribution package versions may lag upstream; production image distribution should pin an approved digest and test upgrades.

- **C/C++:** `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hpp`, `.hxx`, `.hh`.
- **Python:** `.py`. Bandit's supported syntax follows the Python interpreter in the container; newer syntax can produce processing errors.
- **Shell:** `.sh`, `.bash`, `.ksh`. Extensionless scripts, PowerShell, and fish are not included. ShellCheck diagnoses unsupported shell syntax.
- One language per scan. Eligible file counts are not measurements of complete scanner coverage. No SLOC count or fabricated progress percentage is reported.
- Repository `.bandit` / `.shellcheckrc` files are not loaded. ShellCheck inline directives still apply; Bandit `# nosec` suppressions are ignored.
- Bandit reports JSON with original severity, confidence, rule and CWE where available. [Command reference](https://bandit.readthedocs.io/en/latest/man/bandit.html) · [JSON format](https://bandit.readthedocs.io/en/latest/formatters/json.html).
- ShellCheck's wrapper scans supported files in batches, preserves SC rule IDs and native severity, and handles exit code 1 as findings. Read/invocation failures are retained as coverage errors. [Command and exit-code reference](https://github.com/koalaman/shellcheck/blob/master/shellcheck.1.md).
- Processing errors label coverage incomplete and preserve any usable findings and raw evidence. They are not presented as clean success.

For a small demonstration, scan `GrootVN/flame-analysis` at revision `feat/repository-analysis`: Python directory `tests/fixtures/scanners/python` produces B307; shell directory `tests/fixtures/scanners/shell` produces SC2086. These are deliberately flagged static-analysis fixtures, not application code to execute.

### Consolidation and review

Parsers retain original scanner observations, including rule, path/location, message, native severity, and evidence. Paths are normalized relative to the repository. Exact matches of **scanner + rule + file + line + message** are consolidated with provenance and a versioned grouping reason. Different rules and tools remain separate until explicit equivalence mappings are validated. Same line/category alone is not sufficient. Severity scales are not equated across tools.

Reviews are stored separately as unreviewed, confirmed, false_positive, or accepted_risk. A review uses an expected version to detect concurrent edits and does not rewrite scanner evidence. The current reviewer is the shared workspace owner; cross-commit review carryover is not implemented.

## API and data

These are the **implemented** single-owner routes. Planned project-scoped routes and a private GitHub repository picker are not available.

| Method | Route | Behavior |
| --- | --- | --- |
| GET | `/api/tools` | Languages, scanner capabilities and image availability |
| GET | `/api/revisions?repository=owner/repo` | Default branch and first 100 branches/tags; manual refs accepted |
| POST | `/api/validate` | Resolve configuration/ref and report image availability |
| POST | `/api/scans` | Queue scan; requires `Idempotency-Key` header |
| GET | `/api/scans?limit=50&offset=0` | Paginated history |
| GET | `/api/scans/{id}` | Scan summary without finding bodies |
| POST | `/api/scans/{id}/cancel` | Idempotent cancellation request |
| GET | `/api/scans/{id}/events?after=0` | Up to 500 persisted sequenced events; UI polls |
| GET | `/api/scans/{id}/findings` | `q`, `status`, `tool`, `group`, `offset`, `limit` filters |
| PATCH | `/api/scans/{id}/findings/{findingId}/review` | Review status/note and expected version |
| GET | `/api/scans/{id}/report?format=csv` | On-demand CSV; `text` also supported |
| GET | `/api/scans/{id}/raw/{tool}.{stdout,stderr}` | Allowlisted artifact download after termination |

Example submission:

```json
{
  "repository": "owner/repo",
  "revision": "main",
  "subdirectory": "src",
  "language": "python",
  "mode": "default",
  "toolIds": [],
  "groupBy": "file"
}
```

Languages are `cpp`, `python`, `shell`; modes are `default`, `custom`; grouping is `file`, `type`. Empty revision uses the default branch. Default mode computes effective tool IDs; custom mode requires a compatible nonempty subset. Creation returns 202. Reusing an idempotency key with the same effective configuration returns the existing scan; a different configuration returns conflict.

### Current storage model

SQLite contains `scans` rows with configuration, target SHA, tool runs, findings/observations, reviews and warnings in a JSON snapshot, plus an indexed `events` table. Related records are not separate relational entities in this release.

| Saved information | Important contents |
| --- | --- |
| Scan/target | ID, repository identity, requested revision, resolved commit, directory, language, effective tools, timestamps, state |
| Tool run | Tool ID, parser version, outcome, observation count, processing errors where present |
| Finding | Stable hash ID, path/line, rule/category, message, native severity, observations, grouping version/reason |
| Review | Status, note, version, updated timestamp, shared-owner identity |
| Event | Sequence, scan ID, type, timestamp, bounded message |
| Artifacts | Per-scan raw stdout/stderr files, stored separately from SQLite |

Finding queries are paginated with stable ordering. GitHub source links use the saved commit, URL-encoded relative path, and a positive line anchor when available. Text/CSV exports come from a single saved result/review snapshot and include outcome and provenance. CSV quotes fields and neutralizes formula-leading cells. Exports are generated on demand rather than retained as versioned report artifacts.

## Operations

### Configuration and access

| Variable | Default | Meaning |
| --- | --- | --- |
| `FLAME_DATA_DIR` | `.flame` | SQLite/artifact/work directory, relative to launch directory unless absolute |
| `FLAME_SCANNER_IMAGE` | `flame-scanners:local` | Scanner image; each run pins its resolved image ID |
| `FLAME_HOST` | `127.0.0.1` | Listen address |
| `PORT` | `3000` | HTTP port |
| `FLAME_ACCESS_TOKEN` | unset | Shared workspace bearer token |

Use `python -m flame`, which refuses non-loopback binding without a token. An embedding deployment must enforce this requirement itself. For remote use, configure a token and TLS through an authenticated reverse proxy. Static UI files are public; configured token checks protect `/api/` routes. The browser stores its token in sessionStorage and sends it in Authorization headers; cross-origin API requests are rejected. Tokens should not appear in URLs, logs, artifacts, or version control.

All token holders share one owner's workspace. This is not a multi-tenant deployment. Linux/WSL2 is required for the filesystem lock; run one process per data directory.

### Persistence and recovery

`.flame/flame.sqlite` holds queue/history/findings/reviews; `.flame/artifacts/{scanId}` contains raw output; `.flame/work/{scanId}` is temporary. Checkouts are deleted after runs or recovery. Raw outputs and saved snapshots are retained indefinitely; there is no retention scheduler or delete API. Establish a storage budget before long-running use.

The queue survives restart. Waiting jobs resume; interrupted active jobs become failed and are not silently retried. Startup removes orphan containers/workspaces. A filesystem lock enforces the single-process model; distributed worker leases are future work.

Back up SQLite and artifact directories together with the application stopped. Restore both into the data directory, start one instance, and verify saved history and a report. For a development reset, stop the app and move its data directory aside. Do not commit scan data or source evidence.

For failures, inspect tool errors and raw output first, then service stderr. Check `docker info` for daemon/mount access, rebuild the image for missing tools, and verify GitHub repository/revision availability and API rate limits. The README covers user-facing troubleshooting.

### Build trust

A TLS-inspecting managed environment may require its trusted CA during pip installation inside Docker. Use a temporary Dockerfile with a BuildKit secret mount and `PIP_CERT` pointing to the CA for that step. Retain TLS verification and keep the CA out of image layers. Normal users should first try the unmodified Dockerfile; environment-specific trust settings are not committed.

## Verification

From the activated virtual environment:

```bash
python -m unittest discover -s tests -v
node --check static/app.js
```

Node.js is only needed for the syntax check. The regular suite runs 20 unit/API tests and skips five optional real-container tests. After building the scanner image:

```bash
FLAME_RUN_DOCKER_TESTS=1 python -m unittest discover -s tests -p test_containers.py -v
```

Container tests cover actual Bandit/ShellCheck findings, clean reports, processing errors, and repository configuration isolation. GitHub CI runs unit and scanner-container jobs.

For browser acceptance, start the app separately, then install Playwright and run:

```bash
python -m pip install playwright
python -m playwright install chromium
python tests/browser_acceptance.py
python tests/browser_languages.py
```

Set `CHROMIUM_PATH` for an existing browser executable, `FLAME_TEST_URL` for another server address, and `FLAME_ACCESS_TOKEN` for a protected test target. Screenshots/reports are written to `.flame/acceptance` by default (`FLAME_TEST_OUTPUT` overrides it). Tests create real scans/reviews and require network/Docker. The C/C++ test uses `david-a-wheeler/flawfinder`; the new-language test uses the public fixtures above.

Verified baseline: 25 tests passed with container checks enabled, plus C/C++/Python/shell browser flows covering exact source links, reviews, export, and repeat settings. C/C++ also covers reload persistence, filtering and mobile layout. The expanded image reported Cppcheck 2.10, Flawfinder 2.0.19, Bandit 1.9.4 and ShellCheck 0.9.0. The C/C++ acceptance snapshot at `c4216b74cf2639ffa98503768bd6e4299b5440c9` had 11 eligible files, 102 observations and 98 findings. Counts may change with revisions or tool versions.

## Roadmap

Implemented: public GitHub snapshots, four local scanner adapters, language-aware selection, persistent queue/history, cancellation/restart recovery, evidence-preserving consolidation, manual review, text/CSV exports, and user documentation.

Future work, not current capabilities:

1. GitHub App installation access, private repositories, and an authorized repository picker.
2. Wokkah project/user integration with project-scoped authorization and reviewer audit history.
3. More language adapters, including Java; an explicit isolated build stage for compiled-code tools.
4. Validated cross-tool equivalence mappings and cross-commit review fingerprints.
5. Distributed job leases, automatic retention, and saved versioned report artifacts.
6. PR/webhook triggers and GitHub checks; submodules/LFS and automatic mixed-language plans.

A future project API can use `/projects/{projectId}/analysis/...` routes with project-scoped scan keys and access checks. Separate relational entities for targets, tool runs, observations, findings, review history, and artifacts should accompany that migration. The current `/api/...` contract remains authoritative until such a migration is implemented.

[Semgrep Community Edition](https://docs.semgrep.dev/semgrep-ce-languages) is a candidate for broader analysis, but is not integrated. It needs an explicit offline rule bundle with versioning and known licensing; community and proprietary offerings differ.

FLAME's core workflow is based on [US10762211B2, Source code diagnostic instrument](https://patents.google.com/patent/US10762211B2/en). GitHub snapshots, saved review history, progress replay, and restricted workers are project extensions beyond the patent's described GUI workflow. Earlier detailed design proposals remain available in Git history.
