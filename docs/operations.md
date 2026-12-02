# Implemented release and operations

## Deployment model

The initial standalone implementation uses FastAPI, SQLite, one worker thread, and a vanilla HTML/CSS/JavaScript frontend. A filesystem lock prevents two instances sharing a data directory. Run on Linux/WSL2 against a local Docker daemon that can see the same absolute checkout paths. The Python process needs Docker access; the scanner container never receives the Docker socket or GitHub credentials.

Source map:

| Path | Responsibility |
| --- | --- |
| flame/app.py | Request validation, token/origin checks, API, static interface |
| flame/github.py | Public repository/revision resolution and bounded archive extraction |
| flame/store.py | SQLite snapshots, idempotent queue, events, transactions |
| flame/worker.py | Single-worker lifecycle, processing, cleanup, restart recovery |
| flame/runner.py | Scanner containers, timeout/output/resource limits, versions |
| flame/findings.py | Cppcheck/Flawfinder parsers, exact consolidation, exports |
| static/ | Responsive configuration, history, progress, results, review interface |
| tests/test_analysis.py | API, input, parser, state, consolidation and export tests |
| tests/browser_acceptance.py | Optional live GitHub + Docker + browser check |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| FLAME_DATA_DIR | .flame | Absolute or launch-directory-relative SQLite/artifact/work directory |
| FLAME_SCANNER_IMAGE | flame-scanners:local | Built scanner image; each scan resolves and records the image ID |
| FLAME_HOST | 127.0.0.1 | Listen address; non-loopback entry point requires access token |
| PORT | 3000 | HTTP port |
| FLAME_ACCESS_TOKEN | unset | Shared workspace bearer token; keep out of URLs and version control |

Use the documented `python -m flame` entry point. An embedding deployment must enforce its own non-loopback token requirement. The static shell is public; all /api routes require the configured token. The browser retains it in sessionStorage for that tab, and sends it in the Authorization header. No cross-origin API access is enabled.

## Current API

The broader project-scoped proposal in api-and-data.md is a future integration contract. This single-owner release implements:

| Method | Route | Behavior |
| --- | --- | --- |
| GET | /api/tools | Container image availability and supported scanners |
| GET | /api/revisions?repository=owner/repo | Public default branch, first 100 branches/tags; manual refs also accepted |
| POST | /api/validate | Resolve configuration/ref and report scanner availability |
| POST | /api/scans | Queue scan with Idempotency-Key header |
| GET | /api/scans?limit=50&offset=0 | Paginated history |
| GET | /api/scans/{id} | Summary without finding bodies |
| POST | /api/scans/{id}/cancel | Idempotent cancellation |
| GET | /api/scans/{id}/events?after=0 | Up to 500 persisted sequenced events; polled by UI |
| GET | /api/scans/{id}/findings | q/status/tool/group/offset/limit filters |
| PATCH | /api/scans/{id}/findings/{findingId}/review | Status, note and expected review version |
| GET | /api/scans/{id}/report?format=csv | On-demand snapshot export; text also supported |
| GET | /api/scans/{id}/raw/{tool}.{stdout,stderr} | Allowlisted raw artifact download after termination |

Submission fields: repository, revision (empty uses default branch), subdirectory, language (cpp), mode (default/custom), toolIds (cppcheck/flawfinder), groupBy (file/type). Creation returns 202. Resolution occurs in the queued preparation stage, so its pinned SHA is authoritative. To scan an already validated exact commit, submit its SHA as revision.

## Execution guarantees and limits

- Public GitHub only; no host GitHub credentials are used by the application.
- One immutable SHA and one read-only source snapshot per run. No hooks, repository scripts, submodule recursion, or builds are executed.
- Archives: at most 50 MiB downloaded, 100 MiB extracted file data, and 20,000 entries. Links/special files and traversal paths are rejected. A repository containing symlinks is currently unsupported.
- C/C++ source only. File counts mean eligible files, not proof of full scanner coverage. No fabricated SLOC or coverage percentages.
- Scanner containers: non-root, network disabled, read-only filesystem, no capabilities, no new privileges, 512 MiB memory, one CPU, 64 processes, 64 MiB temporary storage, 180-second per-tool timeout, bounded raw stdout/stderr.
- Cppcheck 2.10 and Flawfinder 2.0.19 were verified in the first built image. Debian packages may change on rebuild; scans record image ID and reported tool versions. Production image distribution should pin an approved digest and maintain updates.
- Observations are retained inside each consolidated finding. Exact duplicates within the same scanner/rule/file/line/message merge. Different rules and different tools remain separate until explicit equivalence mappings are validated.
- Scanner-native severity is shown; Flawfinder levels are not equated to Cppcheck severity.
- Completion means all configured tools successfully executed and parsed, not that the repository is vulnerability-free. Partial outcomes preserve successful tools' findings. Cancelled scans do not expose partially consolidated findings.
- Queue survives restart. Active interrupted jobs become failed; orphan containers/workspaces are removed at startup. They are not silently rerun. Queued jobs resume. This is a single-worker recovery model, not a distributed lease implementation.
- Review author is the shared workspace owner. Multi-user identity, project-level authorization, audit history, private-repository access, and Wokkah integration remain future work.
- Text/CSV exports are generated from a single saved result/review snapshot on demand. They are not stored as versioned report artifacts. CSV includes provenance/outcome and neutralizes spreadsheet formula-leading cells.

## Persistence, retention, and recovery

The data directory contains flame.sqlite, artifacts/{scanId}, and temporary work/{scanId}. Workspaces are deleted after runs or restart recovery. Raw outputs and scan/review snapshots are retained indefinitely in this release; there is no automatic retention scheduler or delete API. Set a storage budget and perform backups/retention with the server stopped. To reset a development workspace, stop the server and move its data directory aside before restarting.

Use consistent backups of SQLite and artifact directories while the application is stopped. Restore both into the same data directory and start one instance. Check /api/scans and a saved report after restore. Do not commit data directories, reports containing source evidence, or access tokens.

For diagnostics, check per-tool errors and raw outputs. Missing image: build scanners.Dockerfile. Docker mount failures: verify daemon locality and source permissions. API rate limits: wait for GitHub's public limit to reset. Private/unknown repository: explicit unsupported/unavailable input. Unexpected server failures: inspect the service's stderr logs.

## Validation

Unit/API checks require requirements.txt and use unittest. For a live end-to-end check, start the app and additionally install Playwright in the virtual environment:

```sh
python -m pip install playwright
python -m playwright install chromium
python tests/browser_acceptance.py
```

If Chromium is already installed, set CHROMIUM_PATH to its absolute executable path. The optional test creates a real scan of david-a-wheeler/flawfinder, saves a review, verifies persistence/filtering and CSV download, and captures desktop/mobile views into .flame/acceptance. It requires network and Docker, and intentionally does not run in the unit CI job. Set FLAME_TEST_URL/FLAME_ACCESS_TOKEN if the running test target requires them.

## Distribution dependencies

The scanner image installs Debian's Cppcheck and Flawfinder packages and their transitive dependencies. Their license/copyright notices remain under /usr/share/doc in the image. Review those notices and the project source licenses before redistributing a built image. No project license has been selected on the owner's behalf.
