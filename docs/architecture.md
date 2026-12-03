# System architecture

## Product objective

Provide one reproducible workflow for running multiple source analysis tools against a GitHub revision and inspecting consolidated results with the original scanner evidence preserved.

## User workflow

1. Open a Wokkah project and select FLAME Analysis.
2. Choose a repository accessible through the configured GitHub App installation.
3. Choose a branch, tag, or exact commit; optionally choose a repository-relative directory.
4. Choose C/C++, Python, or shell source and Default or Custom scanner selection. Java remains future work.
5. Validate access, revision, target scope, and tool compatibility.
6. Start a scan. Resolve and persist its exact commit SHA before scanning.
7. Follow checkout, scanner execution, and processing progress.
8. Review findings and their contributing observations.
9. Save review decisions and download reports.

## Screens

| Screen | Content and behavior |
| --- | --- |
| History | Repository, requested revision, commit SHA, date, state, finding count; open and repeat actions |
| New scan / Basic | Public repository URL/name, revision selector, directory, language, initial report grouping |
| New scan / Advanced | Default/custom mode; compatible tools, versions, availability, supported options |
| Overview | Immutable target/configuration, outcome, counts, missing coverage, tool failures |
| Progress | Per-tool state, real elapsed time, sequenced logs, cancellation |
| Findings | Paginated search, file/type/tool/review filters, sort and grouping |
| Finding detail | Relative path, line/range, original evidence, source link, review status and note |
| Reports | Text/CSV generation and raw-output downloads |

Default mode selects compatible available tools. Custom mode requires at least one compatible available tool. Show unavailable tools and reasons rather than silently substituting them. Snapshot the effective tool list when submitting the scan. Configuration changes never mutate an existing run.

## Components

```mermaid
flowchart TD
  UI[Wokkah interface] --> API[Analysis API]
  API --> DB[(Database)]
  API --> Queue[Durable job queue]
  Queue --> Worker[Scan orchestrator]
  Worker --> GH[GitHub access and revision resolution]
  GH --> Checkout[Isolated checkout]
  Checkout --> Runner[Scanner adapters]
  Runner --> Raw[(Raw artifacts)]
  Raw --> Parse[Versioned parsers]
  Parse --> Normalize[Normalization and consolidation]
  Normalize --> DB
  DB --> Reports[Report generator]
  Reports --> Artifacts[(Report artifacts)]
  Worker --> Events[Persisted progress events]
  Events --> UI
```

### Service responsibilities

- Repository service: list authorized repositories, resolve revision, obtain short-lived installation credentials.
- Checkout service: fetch an exact commit into a unique workspace; validate scope; record manifest.
- Tool registry: describe installed versions, capabilities, supported inputs, parser versions, and availability.
- Orchestrator: run state transitions, dispatch tools, record outcomes, initiate processing, and finalize.
- Runner: structured process arguments, bounded execution, output capture, child-process cancellation.
- Parser: map one supported scanner format/version into observations; report malformed or unsupported output.
- Consolidator: normalize and group observations using explicit versioned equivalence rules.
- Review service: persist reviewer decisions separately from generated evidence.
- Artifact/report services: authorized storage and exports from persisted results.

## Repository and execution boundaries

Use GitHub App access to selected repositories. Enforce Wokkah project access on every operation and revalidate repository access at dispatch. Do not store credentials in scan snapshots, URLs, events, or artifacts. Installation credentials remain inside the trusted checkout service.

The requested branch/tag is a label; the resolved SHA is authoritative. All tools in a scan consume the same immutable checkout. Persist repository ID and historical owner/name so renames do not change scan identity.

Reject absolute or escaping subdirectories. Resolve real paths and prevent symlink traversal outside the checkout. Disable submodule recursion, LFS hydration, repository hooks, and repository build scripts in the MVP. Show unsupported-input messages where required content is unavailable.

Repository content and scanner output are untrusted. Run tools as an unprivileged process in a restricted worker/container, without GitHub credentials, with bounded CPU/memory/time/output and no network by default. A unique folder alone is not an isolation boundary. Pin scanner versions and pass arguments without shell interpolation.

Java source is supported only by source-capable tools. Compiled-code scanners require an explicit future build/artifact stage; do not claim coverage for them in the MVP.

## Lifecycle and recovery

States: queued -> preparing -> running -> processing -> completed/partial/failed. Active work can enter cancelling -> cancelled. Validate transitions atomically.

- Completed: every selected tool completed and parsed successfully, including valid zero-finding output.
- Partial: at least one tool produced usable processed output, but another selected tool failed or could not be parsed.
- Failed: preparation failed or no tool produced usable output.
- Cancelled: a cancellation request was honored; any retained output is explicitly incomplete.

Tool adapters interpret exit codes; a findings exit code is not necessarily a tool failure. Queue delivery is assumed to be at least once: use a run lease and idempotent stage writes to avoid duplicate execution/results. Heartbeat running work, detect abandoned jobs, and expose an interrupted outcome or bounded retry. Cancellation terminates the process tree and prevents later success finalization.

Persist progress sequence numbers. On reconnection, replay events after the last sequence; the database scan state is authoritative. Show stage/tool progress, not fabricated percentages.

## Consolidation

Preserve raw observations before consolidation. Normalize paths relative to the checkout and keep original location, rule, message, severity, and raw references. Map categories only using explicit mappings. Require compatible location and rule/category identity before grouping; same line or category alone is insufficient. Keep uncertain matches separate. Record consolidation version and reason on each grouping.

Scanner agreement is evidence, not proof of correctness. Review states: unreviewed, confirmed, false_positive, accepted_risk. Review decisions do not delete observations. Carryover between commits is deferred until a separately validated fingerprinting strategy exists.

## Persistence and retention

Database stores scans, tool runs, observations, findings, reviews, and events. Artifact storage keeps raw output and exports under per-scan keys. Cleanup checkouts after finalization or recovery; document configurable artifact retention before production rollout. Reports and downloads enforce the same project authorization as findings. Track artifact checksums and configuration/parser versions for reproducibility.
