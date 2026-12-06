"""Only emit safe metadata: credential values never become FLAME raw artifacts."""
import json
from pathlib import Path
import subprocess
import sys


def scan(target):
    report = Path('/tmp/gitleaks.json')
    process = subprocess.run([
        'gitleaks', 'dir', target, '--config', '/opt/flame/gitleaks.toml',
        '--gitleaks-ignore-path', '/opt/flame/gitleaksignore', '--ignore-gitleaks-allow',
        '--redact=100', '--no-banner', '--log-level=error', '--exit-code=0',
        '--report-format=json', '--report-path', str(report), '--max-archive-depth=0',
    ], capture_output=True, text=True)
    if process.returncode:
        raise ValueError(f'Gitleaks could not complete the snapshot scan (exit {process.returncode})')
    if not report.is_file() or report.stat().st_size > 8 * 1024 * 1024:
        raise ValueError('Gitleaks report missing or exceeds the report-size limit')
    values = json.loads(report.read_text())
    if values is None:
        values = []
    if not isinstance(values, list):
        raise ValueError('Unexpected Gitleaks output')
    safe = []
    for row in values:
        # Do not forward Match, Secret, Line, commit messages or unknown report fields.
        safe.append({'RuleID': str(row['RuleID']), 'File': str(row['File']),
                     'StartLine': int(row['StartLine']), 'EndLine': int(row.get('EndLine', row['StartLine'])),
                     'Secret': 'REDACTED', 'Match': 'REDACTED'})
    return {'results': safe, 'errors': [{'reason':'Scanner reported processing diagnostics; coverage may be incomplete.'}] if process.stderr.strip() else [], 'redacted': True}


if __name__ == '__main__':
    try:
        json.dump(scan(sys.argv[1]), sys.stdout)
    except Exception:
        # Avoid echoing scanner logs or report values even on parser/operational failures.
        print('Secret scan could not complete; no credential values were retained.', file=sys.stderr)
        sys.exit(2)
