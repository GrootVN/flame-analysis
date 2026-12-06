"""Scan supported files without executing them or trusting repository rc files."""
import json
from pathlib import Path
import subprocess
import sys


def scan(directory):
    files = sorted(str(p) for p in Path(directory).rglob("*") if p.is_file() and p.suffix.lower() in {".sh", ".bash", ".ksh"})
    results, errors = [], []
    for index in range(0, len(files), 32):
        batch = files[index:index + 32]
        process = subprocess.run(["shellcheck", "--norc", "--format=json", "--", *batch], capture_output=True, text=True)
        # ShellCheck 1 means findings; 2+ means a file or invocation could not be processed.
        if process.returncode not in (0, 1):
            errors.append({"files": batch, "exitCode": process.returncode, "message": process.stderr[:4000]})
        try:
            findings = json.loads(process.stdout)
            if not isinstance(findings, list):
                raise ValueError("Expected a JSON finding array")
            results.extend(findings)
        except (ValueError, TypeError) as error:
            errors.append({"files": batch, "message": str(error)})
    return {"results": results, "errors": errors, "files": len(files)}


if __name__ == "__main__":
    json.dump(scan(sys.argv[1]), sys.stdout)
