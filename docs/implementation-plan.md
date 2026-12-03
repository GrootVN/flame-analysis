# Implementation plan and acceptance

## Status

- [x] Document GitHub-based workflow and architecture.
- [x] Define proposed API, data, and execution contracts.
- [x] Identify destination repository: GrootVN/flame-analysis; empty repository with no existing application or repository instructions.
- [x] Implement a standalone public-repository C/C++ first release on feat/repository-analysis.
- [x] Verify 13 unit/API tests and a live GitHub/Docker/browser acceptance workflow.
- [x] Expand to Bandit/Python and ShellCheck/shell, with language-aware configuration and image capability detection.
- [x] Verify 20 unit/API checks plus 5 real container checks; Python and shell browser flows pass against public GitHub fixtures.
- [x] Publish general-audience setup, Docker, and scanner-selection guides on the default branch.
- [x] Publish architecture documentation to GitHub main; implementation is delivered on feat/repository-analysis for pull-request review.
- [ ] Complete broader private-repository, Java, Wokkah identity/project integration, and distributed execution scope.

The phase descriptions below remain the broader target. See operations.md for the implemented scope and explicit deviations: public-repository URL entry instead of an installation picker, C/C++/Python/shell only, one shared owner, SQLite queue, polling instead of SSE, exact within-scanner consolidation, and on-demand reports. Private repositories and Java remain future work.

## Verification evidence

Scanner expansion: Bandit 1.9.4 and ShellCheck 0.9.0 are verified in the expanded image. A 25-test run passed, including five real-container tests for findings, clean output, processing errors, and repository configuration isolation. Public GitHub fixture scans produced B307 for Python and SC2086 for shell. Browser checks verified compatible selection, source links to exact commit SHAs, review persistence, CSV downloads, and repeat-scan settings. GitHub CI unit and scanner-container jobs passed. The hosted CI image builds from the unmodified Dockerfile; the local managed environment used a temporary BuildKit CA secret for its TLS-inspecting proxy.

The original C/C++ release evidence follows:

- Python unit/API suite: 13 passing tests covering authentication/origin validation, input validation, archive extraction, idempotency, recovery, review conflicts, pagination, parsers, conservative consolidation, CSV handling, partial failure, and cancellation.
- Scanner Docker image built successfully; verified Cppcheck 2.10 and Flawfinder 2.0.19.
- Live scan target: david-a-wheeler/flawfinder at c4216b74cf2639ffa98503768bd6e4299b5440c9; 11 eligible source files, 102 observations, 98 consolidated findings, both tools completed.
- Browser acceptance: revision loading, real scan, finding review, reload persistence, filtering, CSV download, and 390-pixel mobile layout passed with no JavaScript page errors.
- Python compilation and JavaScript syntax checks passed. GitHub CI execution is unverified until source is published.

## Phase 0 — Repository integration

Inspect repository instructions and existing edits. Identify frontend routing, project authorization, database/migrations, jobs, GitHub integration, artifact storage, and tests. Reuse established infrastructure. Record concrete commands and architectural adaptations here. Use an isolated feature branch; do not overwrite unrelated changes.

Exit: implementation locations and runnable validation commands identified. GitHub App configuration requirements documented without secrets.

## Phase 1 — Interface and contracts

Implement repository/revision selection, Basic/Advanced settings, history, scan overview, progress, findings/detail, and reports. Use clearly labeled fixture data only where backend work is pending. Add typed request/response contracts following the existing stack.

Exit: keyboard-accessible complete flow; loading/empty/error states; unavailable tools explained; invalid configurations blocked; no simulated scan presented as real execution.

## Phase 2 — One real scanner

Implement project authorization, GitHub App access, SHA resolution, isolated checkout, durable job submission, one source-capable scanner adapter/parser, persistence, events, cancellation, and artifact cleanup. Prefer Cppcheck as a candidate for C/C++; confirm installation and supported output before selecting the final tool/version.

Exit: a controlled GitHub fixture revision produces expected findings linked to the exact SHA; valid zero findings works; refresh preserves state; cancellation stops child processes. Private-repository verification requires a configured installation and access to an authorized test repository.

## Phase 3 — Multiple tools and consolidation

Add a second compatible source scanner, retain observations and raw output, implement conservative versioned matching, and preserve scanner provenance. Add source-capable Java tools only after confirming input/version support. Do not silently replace patent-era tools with incompatible alternatives.

Exit: equivalent observations merge; separate same-line issues remain separate; parser/tool failures produce an explicit partial or failed outcome.

## Phase 4 — Review and reporting

Implement versioned review decisions, filtered findings, text/CSV generation, source links, and authorized downloads. Persist exports with snapshot metadata.

Exit: reviews survive reload; stale review edits conflict predictably; exported results match recorded snapshots; CSV handles quotes, newlines, Unicode, and formula-leading values.

## Phase 5 — Reliability and rollout

Verify worker leases/recovery, idempotent submissions, reconnect/replay, resource limits, cleanup, large-result pagination, cross-project authorization, and repository-scope enforcement. Document deployment, pinned scanner versions, license notices, App permissions, retention, backup/restore, and operational diagnostics.

Exit: required project checks pass and runtime prerequisites are explicit. Report unverified production or private-access behavior honestly.

## Required behavioral checks

| Scenario | Expected result |
| --- | --- |
| Branch advances after scan submission | All findings retain the pinned SHA |
| Selected repository inaccessible | Clear failure; no checkout or credential leakage |
| Escaping subdirectory or symlink | Reject or prevent access outside target |
| Missing source or compiled-only input | Explicit unsupported/empty-input outcome |
| Tool reports findings via nonzero exit | Adapter classifies correctly |
| One tool fails, another succeeds with zero findings | Partial result with usable coverage and warnings |
| All tool outputs unparseable | Failed outcome, raw artifacts retained |
| Same file/line, distinct rules | Separate findings unless explicit equivalence exists |
| Repeated creation request | One scan for the same key/payload |
| Cancel races with completion | One valid terminal state; no surviving tool process |
| Worker restarts | Lease recovery; no duplicate observations/finalization |
| User opens another project's scan/artifact | Access denied |
| Large result set | Paginated queries; bounded event/log payloads |

## Deferred scope

Automatic PR scans, webhooks and GitHub checks; executing repository build commands; compiled Java analysis; submodules and LFS; mixed-language automatic scan plans; cross-commit review carryover; automated remediation; claims of automatic false-positive elimination.
