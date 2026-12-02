# API and data contract

Routes below are proposed contracts, to be adapted to the destination repository's conventions. All operations require authenticated Wokkah project access. Repository selection is additionally scoped to authorized GitHub App installations.

## Endpoints

| Method | Route | Behavior |
| --- | --- | --- |
| GET | /projects/{projectId}/analysis/repositories | Paginated authorized repository picker |
| GET | /projects/{projectId}/analysis/repositories/{repositoryId}/revisions | Paginated branch/tag search |
| GET | /projects/{projectId}/analysis/tools | Installed tools, capabilities, versions, availability |
| POST | /projects/{projectId}/analysis/validate | Validate configuration; return resolved SHA and effective tools |
| POST | /projects/{projectId}/analysis/scans | Idempotently create scan and queue work; return 202 and scan ID |
| GET | /projects/{projectId}/analysis/scans | Cursor-paginated history |
| GET | /projects/{projectId}/analysis/scans/{scanId} | Configuration, target snapshot, outcome, counts, tool runs |
| POST | /projects/{projectId}/analysis/scans/{scanId}/cancel | Idempotent cancellation request |
| GET | /projects/{projectId}/analysis/scans/{scanId}/events | SSE with event IDs and Last-Event-ID replay |
| GET | /projects/{projectId}/analysis/scans/{scanId}/findings | Cursor pagination and filters |
| GET | /projects/{projectId}/analysis/scans/{scanId}/findings/{findingId} | Detail and contributing observations |
| PATCH | /projects/{projectId}/analysis/scans/{scanId}/findings/{findingId}/review | Review status/note with expected version |
| POST | /projects/{projectId}/analysis/scans/{scanId}/reports | Generate text/CSV artifact from a result/review snapshot |
| GET | /projects/{projectId}/analysis/scans/{scanId}/artifacts/{artifactId} | Authorized download |

## Submission example

```json
{
  "repositoryId": "github-repository-id",
  "revision": {"kind": "branch", "value": "main"},
  "subdirectory": "src",
  "language": "cpp",
  "mode": "custom",
  "toolIds": ["cppcheck", "flawfinder"],
  "groupBy": "file"
}
```

Use an Idempotency-Key header for scan creation. Reusing the key with the same payload returns the same scan; a different payload returns conflict. Validation is advisory: scan creation revalidates and pins its own resolved commit. If the UI requires the exact validated commit, submit that SHA as a commit revision. Persist the effective tool list, versions, and options, including in default mode.

## Entities

| Entity | Fields |
| --- | --- |
| Scan | id, projectId, creatorId, requestedAt, startedAt, completedAt, state, targetSnapshot, configurationSnapshot, counts, warnings, version |
| TargetSnapshot | repositoryId, owner, name, requestedRevisionKind/value, resolvedCommitSha, subdirectory, manifestDigest |
| ConfigurationSnapshot | language, mode, effectiveToolIds, toolVersions/options, grouping, schemaVersion |
| ToolRun | id, scanId, toolId/version, state, timestamps, exitCode, parserVersion, usableOutput, failureCode/message |
| Observation | id, toolRunId, originalRuleId, originalPath/location/message/severity, normalizedPath/location/category, rawArtifactId/reference |
| Finding | id, scanId, path, location, category, description, severityOrUnknown, consolidationVersion |
| FindingObservation | findingId, observationId, groupingReason |
| Review | findingId, status, reviewerId, note, updatedAt, version |
| Event | scanId, sequence, type, timestamp, payload |
| Artifact | id, scanId, toolRunId optional, kind, storageKey, mediaType, byteCount, checksum |
| Report | artifactId, scanId, format, createdAt, resultVersion, reviewSnapshotTime, filters |

Unique constraints: scan creation key within project/requester scope; event sequence within scan; observation membership within a finding. Index history by project/date and findings by scan/path/category. Keep original and normalized severities distinct; do not invent a shared severity when mapping is unknown.

Finding filters: path, category, toolId, reviewStatus, severity, text. Sorting uses a stable ID tie-breaker. Counts distinguish raw observations, consolidated findings, successful tools, failed tools, files eligible, and files actually scanned where a tool can report them. Unknown coverage is null, not zero.

## Events and errors

Events include scan.state_changed, checkout.completed, tool.started, tool.completed, tool.failed, processing.completed, log.appended. Bound log payload sizes; full logs belong in artifacts. Replay retention gaps require clients to refresh scan state.

Errors contain code, user-safe message, fieldErrors when applicable, and requestId. Distinguish inaccessible repository, unknown revision, invalid scope, incompatible/unavailable tool, queue failure, checkout failure, timeout, unsupported output, and cancellation. Never return credentials or unrestricted host paths.

## Source links and exports

Build GitHub source links from the saved repository identity, exact commit SHA, URL-encoded relative path, and validated positive line number. Omit the line anchor if unavailable.

Reports include target SHA, tool/parser versions, outcome and incomplete-coverage warnings, unique findings, and scanner provenance. Use an explicit CSV delimiter and standard quoting; escape spreadsheet formula-leading cells in spreadsheet-safe exports. Text/CSV must agree with their recorded result/review snapshot. Raw artifact exports remain available separately.
