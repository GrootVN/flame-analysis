"""Scan an exact public PR head using a trusted engine checkout; never run target code."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import tempfile

from .app import ScanInput, effective_config
from .github import GitHub, repository_name
from .store import Store
from .worker import Worker


def decision(scan, max_findings=-1):
    if scan['state'] != 'completed':
        return 2, 'Required scanner coverage is incomplete'
    runs = scan.get('toolRuns', [])
    expected = scan.get('toolIds', [])
    if not expected or {r['tool'] for r in runs} != set(expected) or any(r['state'] != 'completed' for r in runs):
        return 2, 'Required scanner coverage is incomplete'
    if scan.get('commit') != scan.get('expectedCommit'):
        return 2, 'Scanned commit does not match required PR head'
    count = len(scan['findings'])
    if max_findings >= 0 and count > max_findings:
        return 1, f'{count} findings exceed the configured threshold {max_findings}'
    return 0, ('Coverage completed; findings require human review (report mode)' if max_findings < 0
               else f'Coverage completed; {count} findings within threshold {max_findings}')


def run(config, output, max_findings=-1, github_factory=None):
    config = effective_config(ScanInput(**config))
    sha = config['revision']
    if not re.fullmatch(r'[0-9a-fA-F]{40}', sha):
        raise ValueError('CI scans require an exact 40-character commit SHA')
    config.update(revision=sha.lower(), expectedCommit=sha.lower())
    if max_findings < -1:
        raise ValueError('max_findings must be -1 (report mode) or nonnegative')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='flame-pr-') as directory:
        store = Store(directory)
        store.create(config, 'ci')
        scan = store.claim()
        worker = Worker(store, github_factory=github_factory)
        old_handlers = {}
        # Cleanup scanner containers on workflow cancellation as well as normal completion.
        def cancel(signum, frame):
            worker.stop.set()
        try:
            for signum in (signal.SIGTERM, signal.SIGINT):
                old_handlers[signum] = signal.signal(signum, cancel)
            worker.run(scan)
        finally:
            for signum, handler in old_handlers.items():
                signal.signal(signum, handler)
        scan = store.get(scan['id'])
        saved = store.save_report(scan['id'])
        code, reason = decision(scan, max_findings)
        (output / 'report.txt').write_text(saved['text'], encoding='utf-8')
        (output / 'report.csv').write_text(saved['csv'], encoding='utf-8')
        # Normalized evidence can include source snippets; Gitleaks values are redacted.
        # Raw scanner streams may contain source text;
        # never upload them automatically from a PR workflow.
        from .evidence import canonical
        (output / 'evidence.json').write_text(canonical(saved['manifest']), encoding='utf-8')
        summary = dict(schemaVersion='flame-pr-v1', repository=config['repository'],
                       expectedCommit=sha.lower(), scannedCommit=scan.get('commit'),
                       state=scan['state'], findings=len(scan['findings']),
                       mode='report' if max_findings < 0 else 'threshold', maxFindings=max_findings,
                       exitCode=code, reason=reason, evidenceId=saved['id'],
                       files={name: hashlib.sha256((output/name).read_bytes()).hexdigest()
                              for name in ('report.txt', 'report.csv', 'evidence.json')})
        (output/'summary.json').write_text(canonical(summary), encoding='utf-8')
        return code, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--language', choices=['cpp', 'python', 'shell'], default='python')
    parser.add_argument('--checks', default='source,secrets,iac')
    parser.add_argument('--subdirectory', default='')
    parser.add_argument('--max-findings', type=int, default=-1)
    parser.add_argument('--output', default='flame-pr-results')
    args = parser.parse_args()
    config = dict(repository=repository_name(args.repository), revision=args.revision,
                  language=args.language, subdirectory=args.subdirectory,
                  analysisTypes=args.checks.split(','))
    # Explicit opt-in credential for trusted GitHub preparation only. Docker scanners
    # receive neither this token nor environment-variable forwarding.
    token = os.environ.get('FLAME_GITHUB_TOKEN') or None
    try:
        code, summary = run(config, args.output, args.max_findings, lambda: GitHub(token=token))
    except ValueError as error:
        parser.exit(2, f'FLAME PR configuration error: {error}\n')
    print(json.dumps(summary, indent=2))
    summary_path = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary_path:
        # All values interpolated here are validated SHA or system-generated numbers/text.
        with open(summary_path, 'a', encoding='utf-8') as stream:
            stream.write(f"### FLAME PR scan\n\nCommit: `{summary['expectedCommit']}`\n\n"
                         f"{summary['reason']}. State: {summary['state']}; findings: {summary['findings']}.\n\n"
                         "Download the evidence artifact to review scope and findings. This is not security certification.\n")
    raise SystemExit(code)


if __name__ == '__main__':
    main()
