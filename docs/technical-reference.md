# FLAME technical reference

For installation and daily use, start with the [README](../README.md). This is the single reference for developers and administrators. It consolidates the previous architecture, API, operations, scanner catalog, and implementation-plan documents.

[Architecture](#architecture) · [Use cases and integration decisions](#use-cases-and-integration-decisions) · [Scanners](#scanners) · [API and data](#api-and-data) · [Operations](#operations) · [Verification](#verification) · [Roadmap](#roadmap)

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

Both diagrams are adapted from the supplied `Overview-html.zip` and `Detailed architecture-html.zip` exports. They illustrate source review and its four language-specific tools. Snapshot credential and deployment-file workflows reuse the same queue, runner, parsing, review and export lifecycle through dedicated Gitleaks/Trivy adapters. HTML copies are static and do not require the exports' React/component runtime. PNG previews display on GitHub; full-size links preserve readable detail without more documentation pages.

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
| `flame/workflows.py` | User questions, bounded coverage, follow-up steps and unavailable integration prerequisites |
| `flame/config_inputs.py` | Shared candidate identification for the deployment-file workflow |
| `scanner-support/` | Trusted scanner configuration and wrappers, including pre-storage credential redaction |
| `static/` | Configuration, history, progress, findings, review, reports |

### Execution boundaries

- Public GitHub repositories only. The application does not inherit host GitHub credentials.
- Source is downloaded as an archive; no repository hooks, builds, scripts, submodule recursion, or LFS hydration are performed.
- Archive limits: 50 MiB downloaded, 100 MiB extracted file data, 20,000 entries. Traversal paths, links, and special files are rejected. Repositories containing symlinks are currently unsupported.
- Each scanner runs as a non-root user with no network, a read-only source mount/filesystem, no capabilities, and no new privileges. Limits: 512 MiB memory (1 GiB for Semgrep), one CPU, 64 processes, 64 MiB temporary storage, 180 seconds per tool, and bounded stdout/stderr (8 MiB combined threshold; retained streams are individually truncated to 8 MiB after an output-limit failure).
- The worker needs local Docker access. Containers do not receive the Docker socket or GitHub credentials. The Docker daemon must see the same absolute source paths as the application.

## Use cases and integration decisions

### Reevaluation of the supplied research

The supplied **Software and Code Security Scanner Research and Grading** report is research input, not a required installation list. Its central observation is useful: different verification techniques answer different questions. Its numerical grades and benchmark percentages are not reproduced as FLAME accuracy claims: those experiments were not replicated on our repositories and the report's opaque citation identifiers are not independently usable references here. Decisions instead use explicit inputs, outputs, operating requirements and acceptance cases, with upstream sources linked below.

FLAME's current input is a public repository snapshot, not Git history, a compiled application, a built image, a deployed service, or a released SBOM. Installing a scanner executable does not supply those missing artifacts or complete its use case. Existing source tools retain their language-specific error/pattern roles. No extra general SAST/SCA/IaC engine is added merely to increase finding count.

### Interface structure and approved delivery sequence

Capabilities are organized by **input**, not by scanner brand: Repository, Running application, Built artifact. The repository form keeps three basic checks visible; dependencies and Python data flow are progressively disclosed under Additional repository checks. Database maintenance and custom tool choices stay in Advanced options. Inventory is collapsed in results. Future tool additions must fit an existing question/input group rather than add another unstructured top-level control.

The approved sequence is dependency assessment + static language/framework inventory, bounded web data-flow rules, runtime/API testing, release integrity, then target-specific fuzzing. The first two stages now have implemented repository profiles. The owner confirmed no staging target/schema, native harness or release artifact is available; the remaining stages are gated in UI/API and retain the readiness criteria below. Those are not completed integrations.

### Available workflows

| User question | Primary tools | Actual scope and completion evidence | Remaining gap |
| --- | --- | --- | --- |
| Are there known unsafe source patterns? | Existing Cppcheck/Flawfinder, Bandit or ShellCheck by language | Configured tools executed and their outputs were processed for a pinned revision | No complete framework/interfile analysis, dependency risk, business-logic or runtime assurance |
| Does this version expose credentials? | Gitleaks only | Snapshot scan with trusted defaults, safe finding metadata and redacted captured output | No history, push protection, live verification, rotation or incident-response automation |
| Are deployment files misconfigured? | Trivy configuration only | Embedded release checks for Dockerfile/Kubernetes; assessed-file counts and processing diagnostics | No Terraform/Helm resolution, cloud state, built-image vulnerabilities or runtime validation |
| Are resolved npm packages vulnerable? | Trivy dependency adapter | Validate package-lock v2/v3 + package.json consistency and required resolved edges; assess all locked identities, including dev packages, against a pinned fresh DB | Other ecosystems/manifests, links/ranges and unresolved packages are incomplete; lock inventory is not installed/build coverage |
| Do modeled request values reach dangerous operations? | Semgrep CE + flame-python-web-v1 | Two local taint rules: Flask args.get, FastAPI query_params.get, Django GET.get → SQL statement argument / open file-path argument | Intrafunction Python accessor model only; no full framework, sanitizer, cross-file or build extraction assurance |

**Non-redundancy decisions:** Gitleaks owns credential discovery. Trivy has separate configuration and dependency adapters; only the latter uses a vulnerability database. Its secret/license scanners remain off. Checkov/KICS and OSV/Grype are not installed in parallel without a measured gap. Semgrep adds two reviewed taint-flow questions instead of a general second ruleset duplicating Bandit's pattern checks. CodeQL remains a build/language/licensing-dependent candidate.

Execution state and security coverage are separate. `completed` means the configured checks ran, not that preventing credential leaks, validating a deployment, or certifying a release is resolved. Saved results and text/CSV exports retain `coverage.scope`, `coverage.limitations` and `coverage.nextSteps`. Zero applicable configuration inputs yields an incomplete/failed assessment, not a clean result. The interactive app has no automatic release gate or secure/not-secure score. The PR command has explicit report/threshold modes, described below.

### Deferred integrations and readiness gates

Users can select any combination of the five available repository checks. One immutable checkout is shared; compatible tool IDs are deduplicated, and candidate files are counted as a union overall and separately per check. Each selected check requires a scanner in custom mode. Missing inputs fail that check without suppressing other findings; any usable result plus an incomplete check yields an overall partial outcome. Multiple analyses can be queued independently, but the local worker executes one analysis and one scanner at a time.

Unready categories also appear as unavailable workflows in the UI/API. They cannot silently be treated as passed checks.

| Use case | Candidate integration | Required inputs/infrastructure | Completion evidence needed |
| --- | --- | --- | --- |
| Broader framework-aware data-flow coverage | Extend the reviewed Semgrep pack; CodeQL where language/build/licensing fits | Actual language/framework inventory, modeled sources/sinks, rule provenance, build extraction where needed | Known vulnerable and known-clean framework cases, documented rule coverage and scan cost; no automatic dismissal of existing findings |
| Other dependency ecosystems / SBOMs | Extend the Trivy adapter first; OSV-Scanner or Grype only for a measured gap | Resolved lockfiles or trusted SBOM, controlled advisory DB refresh/storage and freshness policy, unresolved-version reporting and package identity | Known vulnerable dependency found; clean/unresolved cases distinguished; missing/stale DB blocks a clean assessment |
| Prevent/respond to credential leaks | Git history/pre-commit or GitHub push protection; optional TruffleHog verification | History/PR context, repository permissions, explicit policy for verification calls and provider-side revocation ownership | Synthetic historical/prevention cases, redacted outputs, incident follow-up tied to an owner; snapshot scan never claims prevention |
| Broader IaC policy | Extend Trivy input resolution; Checkov/KICS only for a demonstrated policy gap | Terraform modules/plans/variables or Helm dependencies/values, approved fetch policy and unresolved-resource reporting | Vulnerable/compliant and missing-module/variable cases; no silent partial rendering or cloud-state assurance |
| Built-image/release contents | Trivy image/SBOM; Syft if reusable inventory is needed | Immutable built artifact/image digest, isolated access, exact SBOM linkage and fresh advisory data | Artifact-only dependency found; build/source/SBOM identity mismatch visible; source results not mistaken for image coverage |
| Web/API behavior | ZAP for crawling/security; Schemathesis for schema boundary/state tests; targeted Nuclei only for additional known checks | Authorized staging allowlist, authentication/context, API schema, test data, budgets and reset/cleanup | Authenticated route coverage, reproducible failures and target-scope enforcement |
| Native parser/memory crashes | libFuzzer or AFL++ with sanitizers; ClusterFuzzLite for CI orchestration | Isolated instrumented build, narrow deterministic harness, seed corpus, execution budget and crash storage | Seeded crash reproduced with stack/inputs; sanitizer and corpus/coverage evidence; binary availability alone is insufficient |
| Malicious artifacts and release integrity | Maintained YARA/ClamAV signatures plus provenance/signature/SBOM checks and human review | Release artifacts, trusted expected identities, rule/signature update policy, isolated unpacking and review ownership | Benign/malicious and provenance-failure cases, explicit unknown coverage; no backdoor-free certification |
| Newly disclosed post-release vulnerabilities | Dependency-Track or another continuous SBOM service | Released SBOM ingestion, version/ownership mapping, advisory refresh and notifications | New advisory creates a traceable finding for a released component and its owner |

Commercial SAST/platform candidates in the report—Snyk, Checkmarx, Fortify, Veracode, SonarQube editions and commercial Semgrep—remain procurement/bake-off options where governance, language coverage, support and cost justify them. Burp DAST is a possible commercial runtime alternative. None is enabled or assumed licensed here. Vendor grades, candidate counts and raw finding volume are not acceptance criteria.

Sources checked for the implemented additions: [Gitleaks commands/configuration/redaction](https://github.com/gitleaks/gitleaks), [Trivy configuration scope](https://trivy.dev/docs/latest/scanner/misconfiguration/), and [embedded release checks/offline behavior](https://trivy.dev/docs/latest/scanner/misconfiguration/check/builtin/). The backlog is an integration plan, not a claim that unimplemented capabilities were verified.

## Scanners

Seven scanner executables serving eight adapters run locally without scanner subscriptions or API keys. Local compute, storage, cloud hosting if used, and [Docker Desktop subscription terms](https://docs.docker.com/subscription/) are separate considerations.

| Tool and source | Language | Focus | Upstream license | Installation |
| --- | --- | --- | --- | --- |
| [Cppcheck](https://github.com/danmar/cppcheck) | C/C++ | Programming errors and suspicious behavior | GPL-3.0 | Debian Bookworm package |
| [Flawfinder](https://github.com/david-a-wheeler/flawfinder) | C/C++ | Potentially unsafe functions and patterns | GPL-2.0-or-later | Debian Bookworm package |
| [Bandit](https://github.com/PyCQA/bandit) | Python | Common Python security issues | Apache-2.0 | Pinned to 1.9.4 in `scanner-support/requirements.txt` |
| [ShellCheck](https://github.com/koalaman/shellcheck) | Shell | Syntax, quoting, and scripting mistakes | GPL-3.0 | Debian Bookworm package |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Snapshot, across file types subject to detector exclusions | Potential exposed credentials | MIT | 8.30.1 official binary; source image digest pinned |
| [Trivy](https://github.com/aquasecurity/trivy) | Dockerfile/Kubernetes + resolved npm | Configuration mistakes and separately selected dependency assessment | Apache-2.0 | 0.77.0 official binary; source image digest pinned |
| [Semgrep CE](https://github.com/semgrep/semgrep) | Python web request/accessor model | Two reviewed intrafunction taint rules | LGPL-2.1 | 1.188.0 in a separate pinned virtual environment |

The table identifies upstream tool licenses, not a project license. Debian notices remain under `/usr/share/doc` in the image; Bandit notices/metadata are in its `/opt/bandit` environment. Preserve applicable notices and consult the actual license files when redistributing software/images. No repository license was selected on the owner's behalf.

### Selection and scope

Default mode selects tools matching the workflow; source review additionally matches language. Custom mode rejects incompatible tool IDs. `/api/tools` probes actual commands in the resolved image, so an old image does not advertise newly added tools. Rebuild `scanners.Dockerfile` after scanner updates; recorded image IDs and reported versions identify the environment used for each run. Distribution package versions may lag upstream; production image distribution should pin an approved digest and test upgrades.

- **C/C++:** `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hpp`, `.hxx`, `.hh`.
- **Python:** `.py`. Bandit's supported syntax follows the Python interpreter in the container; newer syntax can produce processing errors.
- **Shell:** `.sh`, `.bash`, `.ksh`. Extensionless scripts, PowerShell, and fish are not included. ShellCheck diagnoses unsupported shell syntax.
- One language per scan. Eligible file counts are not measurements of complete scanner coverage. No SLOC count or fabricated progress percentage is reported.
- Repository-wide workflows do not require a source language. Counts are candidate files, not proof of assessment. Dockerfile names/extensions and YAML with top-level-style `apiVersion`/`kind` markers are configuration candidates; Trivy separately records assessed files. Ordinary YAML is not assumed to be Kubernetes. Unassessed candidates mark coverage incomplete.
- Gitleaks scans the downloaded snapshot, not Git history. The wrapper uses trusted defaults, ignores repository config/ignore files and inline allow comments, requests full redaction and emits only allowlisted metadata. Values, matched lines, commit messages and unknown fields do not enter persisted observations/captured artifacts. No live verification occurs; findings are unverified.
- The Trivy configuration adapter runs only Dockerfile/Kubernetes checks using embedded release policies with updates/telemetry disabled. No vulnerability DB is used. Repository `trivy.yaml` and ignore files are disabled. Expected embedded-check fallback is recognized; other warning/error diagnostics and unassessed candidates mark incomplete coverage. An empty result is not a clean configuration assessment.
- Dependency input validation checks exact resolved versions, required dependency edges and root manifest/lock consistency. Unknown supported-looking ecosystem files are explicit gaps, not silent passes. All supported package identities must appear in Trivy's package report; fewer identities mark coverage incomplete. An explicitly empty, consistent npm inventory can be assessed as zero packages.
- Semgrep uses only the local versioned rule pack; it stages bounded Python files without repository suppression/config files, disables inline nosemgrep suppression, registry configuration, metrics and version-network checks, and records unassessed/syntax-error files. Vulnerable and parameterized/fixed-input cases cover the three modeled accessor styles. Python syntax follows the scanner interpreter; unsupported syntax is incomplete coverage. Semgrep's limit is 2,000 Python files / 32 MiB and 1 GiB memory; other scans retain their 512 MiB limit.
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
| GET | `/api/tools` | Workflows, deferred prerequisites, languages, scanner capabilities and image availability |
| GET | `/api/advisories` | DB readiness, upstream timestamps, checksum and refresh status |
| POST | `/api/advisories/refresh` | Authenticated background DB-only update; no analysis-history entry |
| GET | `/api/revisions?repository=owner/repo` | Default branch and first 100 branches/tags; manual refs accepted |
| POST | `/api/validate` | Resolve configuration/ref and report image availability |
| POST | `/api/scans` | Queue scan; requires `Idempotency-Key` header |
| GET | `/api/scans?limit=50&offset=0` | Paginated scan list: `view=all` (default), `active` (queue/running), or `latest` (latest final result per repository) |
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
  "subdirectory": "",
  "analysisTypes": ["source", "secrets", "iac"],
  "language": "python",
  "mode": "default",
  "toolIds": [],
  "groupBy": "file"
}
```

`analysisTypes` accepts a nonempty list containing `source`, `secrets`, `iac`, `dependencies`, `semantic`; order and duplicates are normalized. The list takes precedence over the legacy single `analysisType` field (default `source` for older clients). Saved `analysisType` is the single type or `combined`; a combined request requires the list. Legacy single-check requests remain supported. Source languages are `cpp`, `python`, `shell`; `semantic` currently requires Python, and analyses without source/data-flow checks normalize language to null. `inputType` defaults to `repository`; other input types are rejected until their integrations are ready. Deferred types cannot be queued. Modes are `default`, `custom`; grouping is `file`, `type`. Empty revision uses the default branch. Default mode computes effective tool IDs; custom mode requires a compatible nonempty subset with at least one tool for each selected check. Creation returns 202. Reusing an idempotency key with the same effective configuration returns the existing scan; a different configuration returns conflict.

### Current storage model

SQLite contains `scans` rows with configuration, target SHA, tool runs, findings/observations, current reviews and warnings in a JSON snapshot, an indexed `events` table, append-only `review_history`, and immutable `reports` snapshots. Related records are not separate relational entities in this release.

| Saved information | Important contents |
| --- | --- |
| Scan/target | ID, repository identity, requested revision, resolved commit, directory, selected analysis types, source language, effective tools, scope/limitations/follow-up, per-check candidate counts/outcomes, timestamps, state |
| Tool run | Tool ID, parser version, outcome, observation count, assessed-file count where supported, processing errors where present |
| Finding | Stable hash ID, path/line, rule/category, message, native severity, observations, grouping version/reason |
| Review | Status, note, version, updated timestamp, shared-owner identity |
| Event | Sequence, scan ID, type, timestamp, bounded message |
| Artifacts | Per-scan captured stdout/stderr files, stored separately from SQLite; credential output is sanitized before persistence |

Finding queries are paginated with stable ordering. GitHub source links use the saved commit, URL-encoded relative path, and a positive line anchor when available. Text/CSV exports come from a single saved result/review snapshot and include outcome, provenance, analysis type, scope, limitations, next steps and per-check outcomes even for zero findings. CSV quotes fields and neutralizes formula-leading cells. Each export now saves a content-addressed evidence snapshot and its text/CSV bytes. The new history/report endpoints are described below.

## Operations

### Configuration and access

| Variable | Default | Meaning |
| --- | --- | --- |
| `FLAME_DATA_DIR` | `.flame` | SQLite/artifact/work directory, relative to launch directory unless absolute |
| `FLAME_ADVISORY_DIR` | data-directory/advisories | Versioned advisory cache; Compose uses `/advisories` |
| `FLAME_ADVISORY_VOLUME` | unset / Compose `flame-advisories` | Dedicated advisory volume; only DB data is mounted into maintenance/scanner containers |
| `FLAME_WORK_VOLUME` | unset | Compose data-volume name; mount only `work/{scanId}/source` into each scanner via Docker Engine 26+ `volume-subpath`; unset keeps the direct-Python bind mount |
| `FLAME_SCANNER_IMAGE` | `flame-scanners:local` | Scanner image; each run pins its resolved image ID |
| `FLAME_HOST` | `127.0.0.1` | Listen address |
| `PORT` | `3000` | HTTP port |
| `FLAME_ACCESS_TOKEN` | unset | Shared workspace bearer token |
| `FLAME_PUBLIC_ORIGIN` | unset | Exact external HTTP(S) origin when a reverse proxy rewrites Host, e.g. `https://flame.example.com`; no wildcard or path |

Use `python -m flame`, which refuses non-loopback binding without a token. An embedding deployment must enforce this requirement itself. For remote use, configure a token and TLS through an authenticated reverse proxy. If its public origin differs from the upstream Host, set `FLAME_PUBLIC_ORIGIN` to the exact browser-facing origin and restart. Only that explicitly configured origin and the direct request origin are accepted; `Forwarded`/`X-Forwarded-Host` do not grant trust. This does not enable wildcard CORS or bypass the token. Static UI files are public; configured token checks protect `/api/` routes. The browser stores its token in sessionStorage and sends it in Authorization headers. Tokens should not appear in URLs, logs, artifacts, or version control.

All token holders share one owner's workspace. This is not a multi-tenant deployment. Linux/WSL2 is required for the filesystem locks. Compose runs one API plus one execution worker per data directory; the Python alternative remains a single combined process.

### Local Docker deployment

`Dockerfile` builds the Python 3.12 app plus Docker CLI with non-root default UID 10001 and an image-level API healthcheck. Compose binds `127.0.0.1:${FLAME_PORT:-3000}` and shares the named `flame-analysis-data` volume between an API and a separate worker. Only the worker mounts Docker’s socket. `Start-Flame.ps1` checks a Linux Engine 26+, preserves existing settings, generates a local token in ignored `.env` when absent, builds both images and waits for startup. No native Windows Python/WSL distribution is used by this option.

The worker runs as UID 10002 with the Docker socket’s supplementary group; the API runs as UID 10001 without that group or socket. Neither service has a writable root filesystem or Linux capabilities. The Docker-capable worker remains a trusted Docker-administrator component: separation reduces web-process authority but does not sandbox a compromised worker from the daemon. The API token is not passed to the worker. Scanner mounts use **volume-subpath** to select just the current extracted checkout, preserving `/src` paths, read-only access and existing non-root/no-network/resource restrictions. Mounting the whole data volume into scanners would expose other jobs, the database and artifacts, so it is deliberately avoided. The direct-Python path retains its original host bind mount.

`FLAME_DATA_VOLUME` optionally changes the Compose volume name; `FLAME_PORT` changes the published loopback port. Existing host `.flame` histories are separate from this volume and are not migrated automatically. Keep `.env` private; it is excluded from Git and the image build context. App/CLI base image digests are pinned and should be tested when updated.

The Compose acceptance check submits one real three-check analysis against public fixtures, verifies findings/CSV, and can verify persisted results with `--existing` after restarting the app. CI builds both images and uses `tests/compose.ci.yaml` with an isolated fixture-backed worker entrypoint to avoid GitHub's shared-runner API limits. The API, queue, Docker socket, volume-subpath mounts, scanners and restart persistence remain real. That test entrypoint is never included in the production image or normal launcher; actual GitHub downloads were also verified on Windows Docker Desktop. CI removes its service containers after testing. Do not remove a user's data volume when stopping the service.

### Advisory freshness and maintenance

Dependency scans never download data. A separate authenticated refresh starts a trusted, restricted maintenance container with network access and only the advisory volume (no source checkout or Docker socket). It downloads schema-2 data from `ghcr.io/aquasecurity/trivy-db:2`, validates metadata, hashes the DB and atomically publishes an immutable version. The maintenance container uses UID 0 to manage that dedicated cache; untrusted-code scanners remain UID 65534 with no network, read-only mounts and dropped capabilities.

A scan pins one version and verifies its SHA-256 before execution. It rejects missing/invalid schemas, future timestamps, data older than 48 hours, or more than 24 hours past upstream NextUpdate. The read-only DB mount, offline flags and in-memory Trivy cache prevent updates during a scan. Reports retain DB checksum, source, upstream/download timestamps and scanner-image identity. Failed updates preserve the previous published version; stale data cannot produce a clean result. Retention keeps two versions plus active pins. Run one app instance per advisory volume. CLI workers can use `FLAME_ADVISORY_DIR` to read a prepared cache outside their temporary job store; PR defaults remain the three basic checks until an updated trusted engine and fresh cache are explicitly configured.

The inventory is static file/import inspection only. It neither imports repository modules nor executes package-manager/install/build scripts. Framework hints and unsupported dependency inputs are saved with final results and exports; they are not complete security coverage claims.

### Persistence and recovery

`.flame/database/flame.sqlite` holds queue/history/findings/reviews; `.flame/artifacts/{scanId}` contains raw output; `.flame/work/{scanId}` is temporary. Checkouts are deleted after runs or recovery. Raw outputs and saved snapshots are retained indefinitely; there is no retention scheduler or delete API. Establish a storage budget before long-running use.

The sidebar separates active jobs from final results. `view=latest` collapses completed/partial/failed runs to the newest submitted finished run per repository (case-insensitive) **before** pagination; active or cancelled runs do not replace a final result. Updating an old review does not promote that old run. This is a presentation change: existing records, reviews, raw artifacts and direct report links remain stored, and `view=all` remains available for existing API clients.

The queue survives restart. Waiting jobs resume; interrupted active jobs become failed and are not silently retried. Startup removes orphan containers/workspaces. Separate filesystem locks enforce one API and one worker per data directory; distributed worker leases are future work.

Back up SQLite and artifact directories together with both services stopped. Restore both into the data directory, start one instance, and verify saved history and a report. For a development reset, stop the app and move its data directory aside. Do not commit scan data or source evidence.

For failures, inspect tool errors and raw output first, then service stderr. Check `docker info` for daemon/mount access, rebuild the image for missing tools, and verify GitHub repository/revision availability and API rate limits. The README covers user-facing troubleshooting.

### Build trust

A TLS-inspecting managed environment may require its trusted CA during pip installation inside Docker. Use a temporary Dockerfile with a BuildKit secret mount and `PIP_CERT` pointing to the CA for that step. Retain TLS verification and keep the CA out of image layers. Normal users should first try the unmodified Dockerfile; environment-specific trust settings are not committed.

## Verification

From the activated virtual environment:

```bash
python -m unittest discover -s tests -v
node --check static/app.js
```

Node.js is only needed for the syntax check. Test counts are recorded in the PR after the capability/hardening integration. Ten real-container tests remain opt-in.

```bash
FLAME_RUN_DOCKER_TESTS=1 python -m unittest discover -s tests -p test_containers.py -v
```

Container tests cover actual scanner findings, clean reports, processing errors, repository configuration isolation, credential redaction, offline configuration checks, nested-directory links, and silently skipped malformed manifests. GitHub CI runs unit and scanner-container jobs.

For browser acceptance, start the app separately, then install Playwright and run:

```bash
python -m pip install playwright
python -m playwright install chromium
python tests/browser_acceptance.py
python tests/browser_languages.py
python tests/browser_workflows.py
python tests/browser_multiple.py
python tests/browser_history.py
python tests/browser_evidence.py
python tests/browser_capabilities.py
```

The history and evidence browser checks use isolated temporary databases with no scanner execution or new live workspace records/screenshots.

Set `CHROMIUM_PATH` for an existing browser executable, `FLAME_TEST_URL` for another server address, and `FLAME_ACCESS_TOKEN` for a protected test target. Screenshots/reports are written to `.flame/acceptance` by default (`FLAME_TEST_OUTPUT` overrides it). Tests create real scans/reviews and require network/Docker. The C/C++ test uses `david-a-wheeler/flawfinder`; the language and workflow tests use public repository fixtures. The deployment Dockerfile fixture is deliberately unsafe and must not be built/deployed.

Previous capability baseline verification: 67 unit/API tests and ten real-container tests passed. Isolated evidence/history browser checks and a live exact-SHA three-check PR command also passed. Previously verified source/workflow browser coverage is described next. Source browser flows pass for C/C++, Python and shell, including exact source links, reviews, CSV exports and repeat configuration; C/C++ also covers reload persistence, filtering and mobile layout. Credential/deployment browser flows also pass: exclusive tool selection, hidden source-language controls, scope/follow-up on reload and CSV export, repeated workflow settings, exact deployment source links and review, and explicit failure when deployment inputs are absent. Combined-check browser acceptance verifies independent queued analyses, all three checks against one revision, per-check outcomes, preserved source findings when deployment inputs are missing, CSV/reload/repeat settings and mobile layout. Unit tests also preserve retries from clients predating multi-check requests. Real-container tests include risky Kubernetes settings as well as Dockerfiles. The image reports Cppcheck 2.10, Flawfinder 2.0.19, Bandit 1.9.4, ShellCheck 0.9.0, Gitleaks 8.30.1, Trivy 0.77.0 and Semgrep CE 1.188.0. Findings vary with revisions and tool versions.

## Roadmap

Implemented: public GitHub snapshots, eight local scanner adapters across five bounded repository workflows, compatible language/tool selection, explicit scope/limitations/follow-up, persistent queue/history, cancellation/restart recovery, evidence-preserving consolidation, manual review, text/CSV exports, and user documentation.

Future work, not current capabilities:

1. GitHub App installation access, private repositories, and an authorized repository picker.
2. Wokkah project/user integration with project-scoped authorization and per-user reviewer attribution.
3. More language adapters, including Java; an explicit isolated build stage for compiled-code tools.
4. Validated cross-tool equivalence mappings and cross-commit review fingerprints.
5. Distributed job leases and automatic retention. Saved versioned report artifacts are now implemented.
6. Hosted GitHub App/webhook service and private-repository access; submodules/LFS and automatic mixed-language plans. Public PR automation is available through the workflow below.

A future project API can use `/projects/{projectId}/analysis/...` routes with project-scoped scan keys and access checks. Separate relational entities for targets, tool runs, observations, findings, review history, and artifacts should accompany that migration. The current `/api/...` contract remains authoritative until such a migration is implemented.

Runtime, release and fuzzing remain gated because their required user inputs are unavailable. Further scanner integrations follow the readiness gates in [Use cases and integration decisions](#use-cases-and-integration-decisions), rather than adding executables without the inputs needed to complete a user workflow.

FLAME's core workflow is based on [US10762211B2, Source code diagnostic instrument](https://patents.google.com/patent/US10762211B2/en). GitHub snapshots, saved review history, progress replay, and restricted workers are project extensions beyond the patent's described GUI workflow. Earlier detailed design proposals remain available in Git history.


## Automatic pull-request scanning

The reusable `.github/workflows/flame-pr.yml` workflow scans the **event's exact PR head SHA**. `.github/workflows/pr-analysis.yml` enables it for this repository. It checks out a pinned, trusted scanner-engine commit into a separate directory; target PR code is downloaded as a bounded archive and mounted read-only into scanners. It never installs target requirements, runs repository hooks/builds or executes target scripts on the host. All PRs, including public forks, use read-only workflow permissions, no inherited secrets and no persisted checkout credentials.

GitHub's native Actions check is attached to the PR workflow/merge revision. The scan summary and evidence identify the exact head SHA inspected. A new head creates a new workflow run; older work is cancelled. This is not a separately published GitHub App Check Run on the head SHA. Hosting a webhook service is unnecessary for this Actions integration; private-repository/App access remains future scope.

Reuse from another public repository's PR workflow (replace the workflow SHA with an approved full commit containing this workflow):

```yaml
name: FLAME review
on: [pull_request]
permissions:
  contents: read
jobs:
  analysis:
    uses: GrootVN/flame-analysis/.github/workflows/flame-pr.yml@REVIEWED_WORKFLOW_COMMIT_SHA
    with:
      language: python
      checks: source,secrets
      max_findings: -1
```

The library pins its scanner engine to a full commit. Update `engine_revision` deliberately after review; never pass a PR-controlled branch/ref as the engine revision. Protect workflow/engine-pin changes through repository review and branch rules before treating the check as a required merge gate. Select `cpp`, `python` or `shell`; source analysis remains one language per run. Enable `iac` only where Dockerfile/Kubernetes inputs exist. Required absent or incomplete checks fail rather than claiming clean coverage. The workflow is available once its branch/commit is pushed, and automatic triggering depends on the workflow being present in the PR/default-branch configuration; no hosted service is deployed by this change.

Modes are explicit:
- `max_findings: -1` (default): report mode. Success means every selected scanner completed for the required SHA. Findings still require review.
- `max_findings: 0` or another nonnegative integer: additionally fail when the consolidated finding count exceeds the configured threshold. This is a simple deterministic count policy, not a severity-normalized security guarantee. Manual review status does not silently bypass this policy.
- Exit 2: incomplete/failed/cancelled coverage or wrong SHA. Exit 1: completed coverage exceeds the count threshold. Exit 0: the selected mode's conditions hold.

Reports, evidence JSON, manifest ID and per-file SHA256 hashes are uploaded as a workflow artifact even when scan checks fail. They can include source snippets; Gitleaks-detected values are redacted. Raw scanner streams are deliberately not uploaded automatically. No raw-source evidence is printed into the workflow summary. Current support is public repositories only.

Equivalent local invocation from the **trusted engine checkout**:

```bash
python -m flame.ci --repository owner/repo --revision FULL_40_CHARACTER_HEAD_SHA \
  --language python --checks source,secrets --max-findings -1 --output /tmp/flame-pr-results
```

An optional `FLAME_GITHUB_TOKEN` supplies read-only GitHub API authentication for CI rate limits. It is explicit, never loaded from host git credentials and never passed into scanner containers. No credential is required for ordinary public scans, subject to GitHub limits. The PR command uses a temporary data directory, cleans scanner/workspace resources on normal completion and cancellation, and retains only the exported evidence in the output directory.

## Review history and immutable evidence

The existing review endpoint atomically updates current review state and appends a history record containing previous/current review, version, timestamp and authenticated workspace attribution. The existing shared token identifies **one workspace**, not a named human; caller-provided reviewer names are not treated as identity. Wokkah per-user authorization remains separate work. Old pre-migration review edits cannot be recovered: the first new event preserves the existing review as its previous state without inventing missing history.

The UI displays review history, exports evidence JSON and lists previously saved reports. Additional authenticated endpoints:

| Route | Behavior |
| --- | --- |
| `GET /api/scans/{id}/findings/{findingId}/review/history?after=0&limit=100` | Append-only sequenced prior/current decisions; paginate with last sequence |
| `GET /api/scans/{id}/report?format=text\|csv\|json` | Save/reuse an immutable snapshot, then download; JSON is the evidence manifest |
| `GET /api/scans/{id}/reports?limit=50&offset=0` | List saved report IDs/timestamps |
| `GET /api/scans/{id}/reports/{reportId}?format=json\|text\|csv` | Retrieve the exact saved manifest/rendering |

Evidence includes scan configuration, repository/commit, image ID, scanner and parser versions, grouping version, application source fingerprint, current reviews, preserved review history, scope/limitations and raw-artifact sizes/hashes. Text and CSV include image/version/application provenance. Missing legacy provenance is explicitly unknown, not retroactively attributed to today's engine. Application fingerprint hashes installed engine files; Git revision can be unknown in source-only images, and a commit alone does not identify local modifications. For full deployment reproducibility retain the application/scanner image digests and source build metadata together.

`X-Flame-Evidence-ID` is SHA256 of the canonical manifest (UTF-8 JSON, sorted keys, compact separators, no nonfinite numbers). `ETag` hashes the downloaded bytes. SQLite prevents normal application updates/deletes of saved evidence/history, and reads verify stored content hashes. Later reviews create a new snapshot; prior text/CSV bytes are served without re-rendering through future report code.

These are unsigned, content-addressed records. Hashes detect mismatched content; they do not authenticate an issuer or protect against an administrator rewriting the database and its hashes. TrustOS signatures, release-artifact binding, expiry/revocation, per-user audit and formal certification remain outside this change. Back up the database and raw artifacts together as before; exported manifests retain artifact hashes even if raw files are subsequently unavailable.

## Deduplication and false-positive validation

`exact-evidence-v2` merges only exact within-tool matches of rule, path/line, message, severity, category and confidence, retaining every original observation. Severity/confidence disagreements remain separate. Finding IDs change with the new version for **new scans only**; persisted findings/reviews/reports are not rewritten. Cross-tool equivalence is still deliberately unasserted: same line or CWE alone cannot prove a shared defect. A validated mapping would need independent defect-level fixtures before promotion.

Run the committed deduplication safety corpus:

```bash
python -m flame.evaluation tests/fixtures/validation/dedup.json --output validation-result.json
```

It checks exact **group membership**, including distinct same-line rules, cross-tool observations, differing severity/confidence and locations. These are synthetic regression cases, not an empirical accuracy study. The output intentionally has no false-positive percentage when no adjudicated population exists.

For a real frozen study, supply `schemaVersion: flame-validation-v1`, `kind: held_out`, `population`, `samplingProtocol`, `frozenAt`, `scannerProvenance`, and an `alerts` array. Each alert has a unique `id`, `label` (`true_positive`, `false_positive`, `unknown`), and reviewer/evidence references for known adjudications. Retain exact source revisions, scanner images/configuration and case-level evidence at those references. Unknowns are reported separately. Do not tune rules/mappings on the held-out set.

- False-discovery proportion (FDP) is FP/(TP+FP) among adjudicated alerts.
- Conventional false-positive rate (FPR) is FP/(FP+TN). It is computed only when `negativeCases` explicitly supplies independently established negative cases (`id`, boolean `alerted`, reviewer/evidence references).
- The evaluator reports the upper endpoint of a two-sided 95% Wilson interval for FDP. Zero observed errors in a tiny sample does not establish a <2% target. A conditional supported-sample flag requires declared held-out metadata, no unknown alerts, and upper bound below 2%.
- Dataset and evaluator fingerprints accompany results. Metadata alone cannot prove representative sampling, independent adjudication or the truth of case labels: technical validation reviewers must establish those properties. Reports never turn this flag into a universal scanner accuracy claim.

**The project's <2% target remains unproven until an agreed, representative, independently adjudicated study is supplied.** Functional scanner tests, deduplication regression success and a false-positive review dropdown do not establish it. Agree whether FDP or FPR governs the milestone before interpreting its threshold.

Additional upstream references: [Trivy language-package behavior](https://trivy.dev/docs/latest/scanner/vulnerability/), [Semgrep taint model](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview). Native Docker Desktop acceptance also exercises real advisory updates, known vulnerable/clean lockfiles, all five checks and DB provenance via `tests/repository_checks_acceptance.py`; it is opt-in because it needs registry/GitHub access.


## Web/worker privilege boundary and data migration

Compose starts a one-shot `data-init` service before either persistent role. It has no network or Docker socket and only ownership/mode capabilities. It refuses symlinks/hardlinks/special files and live service locks, saves a legacy-database backup, performs a same-filesystem SQLite move after recovery/checkpoint, and establishes these permissions:

| Location | Ownership and access |
| --- | --- |
| Data root | root:10001, sticky/group writable; API cannot rename worker-owned roots |
| `database/` | API:shared group, writable by API and worker for SQLite journals/recovery |
| `work/`, `artifacts/`, `worker-state/` | worker:shared group; API can read/traverse, cannot write |
| Raw scanner streams | worker:shared group, mode 0640 |

The existing database schema/report IDs remain intact. Legacy `flame.sqlite` moves into `database/flame.sqlite`; journal files are quiesced before atomic rename. Direct-Python migration similarly refuses live process locks; back up the host data folder before upgrading. Never initialize/migrate against running services. `Start-Flame.ps1` builds, stops both roles, and then starts the dependency chain. The PowerShell launcher discovers/saves the socket group. Direct Compose deployments on Linux with a nonzero socket group must set `FLAME_DOCKER_GID` accordingly. The default group 0 supports Docker Desktop; this group is granted only to the worker.

The API obtains scanner capabilities from a fresh worker-owned state report, not Docker calls. Expired/dead-worker state reports no available tools. The worker revalidates UUID, repository, revision, subdirectory, supported tools/checks/language and required SHA before filesystem preparation or Docker execution. SQLite row identity is authoritative. The API can still alter its shared queue/database if compromised: this is a bounded worker input contract, not an authenticated multi-tenant queue or protection from API-induced denial of service.

The worker heartbeat detects a dead processing thread, and a process lock prevents a second worker from cleaning another worker’s source files. Interrupted jobs remain explicit failures under the established recovery policy. The dedicated worker needs no HTTP listener or shared-workspace token.

Cppcheck XML is parsed with pinned defusedxml and explicit `forbid_dtd`, `forbid_entities`, and `forbid_external`. Malicious constructs become processing errors/partial coverage, never a clean assessment. Serialization and stored legacy report bytes remain compatible.

`tests/compose_security.py` exercises real deployed identities, absence of a web Docker socket, denied web writes/renames of worker files, protected raw evidence and invalid shared-queue jobs failing closed. The regular Compose acceptance test still executes all three real scanner workflows, and restart checks verify persistence. These checks complement source review; they do not establish tenant isolation, a formal certificate, or real-world false-positive accuracy.


### Advisory refresh across the execution boundary

In split Compose mode, the web API mounts the advisory volume read-only and enqueues only the fixed advisory-refresh operation in SQLite. Pending/running state survives the queue handoff and is exposed as updating until the worker publishes its final status. The worker owns the mutable catalog and pins, so a concurrent refresh preserves versions in use by dependency scans. The updater container mounts only its newly allocated staging directory, never the queue, source, Docker socket or existing published DB versions; its limited CHOWN capability returns downloaded files to the worker UID. Scanners continue to mount advisory data read-only without network access.

A root-owned layout marker lets later `compose up` calls verify an initialized layout without reapplying ownership while services are active. A new migration still requires both service locks to be free. The initializer also migrates ownership of an existing advisory cache without changing its version identity or contents. Supported dependency and semantic checks from the repository-capability work are preserved in the worker contract.

The hardening review separates inherited observations from introduced behavior. XML entity handling and Docker control in the HTTP process have concrete mitigations; the execution worker still holds Docker-administrator authority and remains trusted. Shared-token identity, formal signing/certification, a representative independent accuracy study and distributed leases remain separate requirements. No independent human approval or accredited assurance is implied by the automated review/tests.


Integration checks additionally enforce explicit 0660 SQLite database permissions (SQLite's default creation mode cannot gain group write through umask alone), quiet Bandit JSON output for large input sets, and serial initializer/worker/API startup in the Windows launcher. Container tests can use `FLAME_CONTAINER_TEST_DIR` under a shared test volume when run inside the Linux worker. Current hardening results are recorded in PR #3; no production database or scanner finding is deleted to make checks pass.
