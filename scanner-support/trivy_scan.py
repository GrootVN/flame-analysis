"""Offline configuration checks with explicit processing-error reporting."""
import json
from pathlib import Path
import subprocess
import sys
from config_inputs import candidates


def scan(target):
    process = subprocess.run([
        'trivy', 'config', '--config=', '--ignorefile=', '--skip-check-update', '--skip-version-check',
        '--disable-telemetry', '--misconfig-scanners', 'dockerfile,kubernetes', '--include-non-failures',
        '--cache-dir', '/tmp/trivy', '--format', 'json', '--exit-code', '0', target,
    ], capture_output=True, text=True)
    if process.returncode:
        raise ValueError(f'Trivy configuration analysis failed (exit {process.returncode})')
    errors = []
    for line in process.stderr.splitlines():
        # This expected diagnostic describes the deliberately chosen offline check source.
        if 'Falling back to embedded checks' in line:
            continue
        if '\tERROR\t' in line or '\tWARN\t' in line:
            errors.append({'reason':'Configuration analysis reported incomplete processing', 'message':line[:4000]})
    report = json.loads(process.stdout)
    assessed = set()
    for result in report.get('Results') or []:
        path = Path(result['Target'])
        if not path.is_absolute():
            path = Path(target) / path
        result['Target'] = str(path)
        summary = result.get('MisconfSummary') or {}
        if result.get('Class') == 'config' and sum(int(summary.get(key,0)) for key in ('Successes','Failures','Exceptions')):
            assessed.add(path)
    for path in candidates(target):
        if path not in assessed:
            errors.append({'file':str(path),'reason':'A candidate Dockerfile or Kubernetes manifest was not assessed; it may be malformed or unsupported.'})
    return {'report': report, 'errors': errors, 'checkSource':'embedded-release-checks'}


if __name__ == '__main__':
    try:
        json.dump(scan(sys.argv[1]), sys.stdout)
    except Exception:
        print('Configuration scan could not complete. No clean assessment was produced.', file=sys.stderr)
        sys.exit(2)
