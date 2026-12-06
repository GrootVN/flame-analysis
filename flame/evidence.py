"""Content-addressed evidence, not signed certification or per-user identity."""
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent.parent


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def application_provenance():
    files = [*sorted((ROOT / 'flame').glob('*.py')), *sorted((ROOT / 'scanner-support').glob('*')),
             ROOT / 'scanners.Dockerfile', ROOT / 'requirements.txt']
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files if p.is_file()}
    try:
        revision = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True, timeout=3, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        revision = None
    return {'revision': revision, 'codeDigest': digest(hashes), 'files': hashes}


def artifact_manifest(directory, scan):
    from .runner import TOOLS
    result = []
    for tool in scan.get('toolIds', []):
        if tool not in TOOLS:
            continue
        for stream in ('stdout', 'stderr'):
            path = directory / 'artifacts' / scan['id'] / f'{tool}.{stream}'
            if path.is_file():
                data = path.read_bytes()
                result.append({'name': path.name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
    return result
