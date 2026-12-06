"""Lossless scanner adapters and conservative consolidation."""
import csv
import hashlib
import io
import json
from pathlib import PurePosixPath
from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException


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
        root = ET.fromstring(output, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (ET.ParseError, DefusedXmlException) as error:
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


class ParsedOutput:
    """A scanner may produce usable findings and explicitly report coverage errors."""
    def __init__(self, observations, errors=(), assessed_files=None, details=None):
        self.observations = observations
        self.errors = errors
        self.assessed_files = assessed_files
        self.details = details or {}


def parse_bandit(output):
    data = json.loads(output)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list) or not isinstance(data.get("errors"), list):
        raise ValueError("Unsupported Bandit JSON output")
    observations = []
    for row in data["results"]:
        observations.append({
            "tool": "bandit", "rule": row["test_id"], "path": source_path(row["filename"]),
            "line": int(row["line_number"]) or None, "severity": row["issue_severity"],
            "message": row["issue_text"], "category": "CWE-" + str(row["issue_cwe"]["id"]) if (row.get("issue_cwe") or {}).get("id") else None,
            "confidence": row.get("issue_confidence"), "original": row,
        })
    return ParsedOutput(observations, data["errors"])


def parse_shellcheck(output):
    data = json.loads(output)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list) or not isinstance(data.get("errors"), list) or not isinstance(data.get("files"), int):
        raise ValueError("Unsupported ShellCheck wrapper output")
    observations = []
    for row in data["results"]:
        observations.append({
            "tool": "shellcheck", "rule": "SC" + str(row["code"]), "path": source_path(row["file"]),
            "line": int(row["line"]) or None, "severity": row["level"],
            "message": row["message"], "category": "shell", "original": row,
        })
    return ParsedOutput(observations, data["errors"])


def parse_gitleaks(output):
    data = json.loads(output)
    if not isinstance(data, dict) or data.get("redacted") is not True or not isinstance(data.get("results"), list) or not isinstance(data.get("errors"), list):
        raise ValueError("Unsupported redacted Gitleaks output")
    observations = []
    for row in data["results"]:
        # Defense in depth: never retain unknown fields from a secret detector report.
        safe = {"RuleID": row["RuleID"], "File": row["File"], "StartLine": int(row["StartLine"]),
                "EndLine": int(row.get("EndLine", row["StartLine"])), "Secret": "REDACTED", "Match": "REDACTED"}
        observations.append({"tool": "gitleaks", "rule": safe["RuleID"], "path": source_path(safe["File"]),
            "line": safe["StartLine"] or None, "severity": "unverified", "category": "credential-exposure",
            "message": "Potential credential in this snapshot. Value redacted; validate exposure and revoke or rotate confirmed credentials.",
            "original": safe})
    return ParsedOutput(observations, data["errors"])


def parse_trivy(output):
    data = json.loads(output)
    if not isinstance(data, dict):
        raise ValueError("Unsupported Trivy configuration output")
    diagnostics = data.get("errors", [])
    if "report" in data:
        data = data["report"]
    results = data.get("Results") if isinstance(data, dict) else None
    if results is None:
        results = []
    if not isinstance(diagnostics, list) or not isinstance(data, dict) or data.get("SchemaVersion") != 2 or not isinstance(results, list):
        raise ValueError("Unsupported Trivy configuration output")
    observations, errors, assessed = [], list(diagnostics), 0
    for result in results:
        if result.get("Class") != "config":
            continue
        summary = result.get("MisconfSummary") or {}
        checks = sum(int(summary.get(key, 0)) for key in ("Successes", "Failures", "Exceptions"))
        if checks:
            assessed += 1
        if int(summary.get("Exceptions", 0)):
            errors.append({"file": result.get("Target"), "reason": "Configuration checks reported exceptions"})
        for row in result.get("Misconfigurations") or []:
            status = row.get("Status", "FAIL")
            if status in {"PASS", "SUCCESS"}:
                continue
            if status not in {"FAIL", "FAILURE"}:
                errors.append({"file": result.get("Target"), "reason": "A configuration check could not be assessed"})
                continue
            location = row.get("CauseMetadata") or {}
            observations.append({"tool": "trivy", "rule": row.get("AVDID") or row["ID"],
                "path": source_path(result["Target"]), "line": int(location.get("StartLine", 0)) or None,
                "severity": row.get("Severity", "UNKNOWN"), "message": row.get("Message") or row.get("Title", "Configuration finding"),
                "category": result.get("Type", "configuration"), "original": row})
    if not assessed:
        errors.append({"reason": "No supported Dockerfile or Kubernetes resources were assessed; this is not a clean assessment."})
    return ParsedOutput(observations, errors, assessed_files=assessed)


def parse_dependencies(output):
    data=json.loads(output)
    if not isinstance(data,dict) or not isinstance(data.get('results'),list) or not isinstance(data.get('errors'),list) or not isinstance(data.get('assessedFiles'),int):
        raise ValueError('Unsupported dependency assessment output')
    observations=[]
    for result in data['results']:
        for row in result.get('Vulnerabilities') or []:
            observations.append({'tool':'trivy-vuln','rule':row['VulnerabilityID'],'path':source_path(result['Target']),
                'line':None,'severity':row.get('Severity','UNKNOWN'),'category':'dependency-vulnerability',
                'message':f"{row['PkgName']} {row['InstalledVersion']}: {row.get('Title') or row['VulnerabilityID']}. Fixed versions: {row.get('FixedVersion') or 'not supplied'}.",
                'original':row})
    errors=list(data['errors'])
    if not data['assessedFiles']: errors.append({'reason':'No supported resolved dependency inventory was assessed'})
    return ParsedOutput(observations,errors,data['assessedFiles'],{'packages':data.get('packages',0),'database':data.get('database',{})})


def parse_semgrep(output):
    data=json.loads(output)
    if not isinstance(data,dict) or data.get('rulePack')!='flame-python-web-v1' or not isinstance(data.get('results'),list) or not isinstance(data.get('errors'),list) or not isinstance(data.get('assessedFiles'),int):
        raise ValueError('Unsupported reviewed data-flow output')
    observations=[]
    for row in data['results']:
        observations.append({'tool':'semgrep','rule':row['check_id'],'path':source_path(row['path']),
            'line':row['start']['line'],'severity':row['extra']['severity'],'message':row['extra']['message'],
            'category':row['extra'].get('metadata',{}).get('cwe','data-flow'),'original':row})
    errors=list(data['errors'])
    if not data['assessedFiles']: errors.append({'reason':'No Python files were assessed by the reviewed rule pack'})
    return ParsedOutput(observations,errors,data['assessedFiles'],{'rulePack':data['rulePack']})


def parse_output(tool, output):
    parsers = {"cppcheck": parse_cppcheck, "flawfinder": parse_flawfinder, "bandit": parse_bandit,
               "shellcheck": parse_shellcheck, "gitleaks": parse_gitleaks, "trivy": parse_trivy,
               "trivy-vuln":parse_dependencies,"semgrep":parse_semgrep}
    parsed = parsers[tool](output)
    return parsed if isinstance(parsed, ParsedOutput) else ParsedOutput(parsed)


def consolidate(observations):
    """Merge exact equivalents only; cross-tool rule equivalence is deliberately deferred."""
    grouped = {}
    for observation in observations:
        key = json.dumps([observation.get(k) for k in ("tool", "rule", "path", "line", "message", "severity", "category", "confidence")])
        if key not in grouped:
            grouped[key] = {
                "id": hashlib.sha256(key.encode()).hexdigest()[:24],
                **{k: observation[k] for k in ("path", "line", "rule", "category", "message", "severity")},
                "observations": [], "review": {"status": "unreviewed", "note": "", "version": 0},
                "consolidationVersion": "exact-evidence-v2",
                "groupingReason": "Exact scanner, rule, location, message, severity, category and confidence; no inferred cross-tool equivalence",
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
        "scanId": scan.get("id", "unknown"), "evidenceId": scan.get("evidenceId", "unsaved"),
        "scannerImage": scan.get("scannerImage", "unknown"), "scannerVersions": scan.get("scannerVersions", "unknown"),
        "applicationProvenance": json.dumps(scan.get("applicationProvenance", {"status": "unknown legacy scan"}), sort_keys=True),
        "configuration": json.dumps({k: scan.get(k) for k in ('subdirectory', 'language', 'mode', 'toolIds', 'groupBy')}, sort_keys=True),
        "groupingVersions": json.dumps(sorted({f.get('consolidationVersion', 'unknown') for f in findings})),
        "repository": scan["repository"], "requestedRevision": scan["revision"],
        "commit": scan.get("commit", ""), "outcome": scan["state"],
        "generatedFromUpdatedAt": scan["updatedAt"], "tools": json.dumps(scan.get("toolRuns", [])),
        "warnings": " | ".join(scan.get("warnings", [])),
    }
    from .workflows import coverage_for, selected_checks
    types = selected_checks(scan)
    coverage = scan.get("coverage") or coverage_for(types)
    metadata.update(analysisType=",".join(types), scope=coverage["scope"],
                    limitations=" | ".join(coverage["limitations"]), nextSteps=" | ".join(coverage["nextSteps"]))
    metadata["checks"] = json.dumps(scan.get("checkRuns", []))
    metadata['inventory'] = json.dumps(scan.get('inventory',{}))
    if format == "text":
        lines = ["FLAME ANALYSIS REPORT", *(f"{k}: {v}" for k, v in metadata.items()), ""]
        for finding in findings:
            lines += [f'{finding["path"]}:{finding["line"] or "?"} [{finding["severity"]}] {finding["rule"]}',
                      finding["message"], f'Review: {finding["review"]["status"]} — {finding["review"]["note"]}', ""]
        return "\n".join(lines)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    context = [metadata[key] for key in ("analysisType", "scope", "limitations", "nextSteps", "checks", "scanId", "evidenceId", "scannerImage", "scannerVersions", "applicationProvenance", "configuration", "groupingVersions", "inventory")]
    writer.writerow(["record", "repository", "commit", "outcome", "path", "line", "rule", "severity", "message", "tools", "review", "note", "analysis_type", "scope", "limitations", "next_steps", "check_outcomes", "scan_id", "evidence_id", "scanner_image", "scanner_versions", "application_provenance", "configuration", "grouping_versions", "repository_inventory"])

    writer.writerow([spreadsheet_cell(v) for v in ["summary", metadata["repository"], metadata["commit"], metadata["outcome"], "", "", "", "", metadata["warnings"], metadata["tools"], "", metadata["generatedFromUpdatedAt"], *context]])
    for f in findings:
        writer.writerow([spreadsheet_cell(v) for v in ["finding", metadata["repository"], metadata["commit"], metadata["outcome"], f["path"], f["line"], f["rule"], f["severity"], f["message"], ",".join(sorted({o["tool"] for o in f["observations"]})), f["review"]["status"], f["review"]["note"], *context]])
    return stream.getvalue()
