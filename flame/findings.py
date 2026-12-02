"""Lossless scanner adapters and conservative consolidation."""
import csv
import hashlib
import io
import json
from pathlib import PurePosixPath
import xml.etree.ElementTree as ET


def source_path(value):
    value = value.replace("\\", "/")
    if value.startswith("/src/"):
        value = value[5:]
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("Scanner reported a path outside the repository")
    return str(path)


def parse_cppcheck(output):
    try:
        root = ET.fromstring(output)
    except ET.ParseError as error:
        raise ValueError("Malformed Cppcheck XML output") from error
    if root.tag != "results" or root.find("errors") is None:
        raise ValueError("Unsupported Cppcheck output")
    observations = []
    for error in root.find("errors"):
        # Cppcheck can emit informational configuration diagnostics without a location.
        location = error.find("location")
        observations.append({
            "tool": "cppcheck", "rule": error.get("id", "unknown"),
            "path": source_path(location.get("file", "")) if location is not None else "",
            "line": int(location.get("line", "0")) or None if location is not None else None,
            "severity": error.get("severity", "unknown"),
            "message": error.get("verbose") or error.get("msg", ""),
            "category": "CWE-" + error.get("cwe") if error.get("cwe") else None,
            "original": ET.tostring(error, encoding="unicode"),
        })
    return observations


def parse_flawfinder(output):
    reader = csv.DictReader(io.StringIO(output))
    required = {"File", "Line", "Name", "Warning", "Level"}
    if not required.issubset(reader.fieldnames or []):
        raise ValueError("Unsupported Flawfinder CSV output")
    observations = []
    for row in reader:
        observations.append({
            "tool": "flawfinder", "rule": row["Name"], "path": source_path(row["File"]),
            "line": int(row["Line"]) or None,
            "severity": "level " + row["Level"],
            "message": row["Warning"] + (" " + row["Suggestion"] if row.get("Suggestion") else ""),
            "category": row.get("Category") or None, "original": row,
        })
    return observations


def consolidate(observations):
    """Merge exact equivalents only; cross-tool rule equivalence is deliberately deferred."""
    grouped = {}
    for observation in observations:
        key = json.dumps([observation[k] for k in ("tool", "rule", "path", "line", "message")])
        if key not in grouped:
            grouped[key] = {
                "id": hashlib.sha256(key.encode()).hexdigest()[:24],
                **{k: observation[k] for k in ("path", "line", "rule", "category", "message", "severity")},
                "observations": [], "review": {"status": "unreviewed", "note": "", "version": 0},
                "consolidationVersion": "exact-rule-message-v1",
                "groupingReason": "Exact scanner, rule, file, line, and message match",
            }
        grouped[key]["observations"].append(observation)
    return sorted(grouped.values(), key=lambda f: (f["path"], f["line"] or 0, f["id"]))


def spreadsheet_cell(value):
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def export_report(scan, format):
    findings = scan.get("findings", [])
    metadata = {
        "repository": scan["repository"], "requestedRevision": scan["revision"],
        "commit": scan.get("commit", ""), "outcome": scan["state"],
        "generatedFromUpdatedAt": scan["updatedAt"], "tools": json.dumps(scan.get("toolRuns", [])),
        "warnings": " | ".join(scan.get("warnings", [])),
    }
    if format == "text":
        lines = ["FLAME ANALYSIS REPORT", *(f"{k}: {v}" for k, v in metadata.items()), ""]
        for finding in findings:
            lines += [f'{finding["path"]}:{finding["line"] or "?"} [{finding["severity"]}] {finding["rule"]}',
                      finding["message"], f'Review: {finding["review"]["status"]} — {finding["review"]["note"]}', ""]
        return "\n".join(lines)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(["record", "repository", "commit", "outcome", "path", "line", "rule", "severity", "message", "tools", "review", "note"])
    writer.writerow([spreadsheet_cell(v) for v in ["summary", metadata["repository"], metadata["commit"], metadata["outcome"], "", "", "", "", metadata["warnings"], metadata["tools"], "", metadata["generatedFromUpdatedAt"]]])
    for f in findings:
        writer.writerow([spreadsheet_cell(v) for v in ["finding", metadata["repository"], metadata["commit"], metadata["outcome"], f["path"], f["line"], f["rule"], f["severity"], f["message"], ",".join(sorted({o["tool"] for o in f["observations"]})), f["review"]["status"], f["review"]["note"]]])
    return stream.getvalue()
