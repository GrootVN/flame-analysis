"""Identify the bounded local inputs promised by the configuration workflow."""
from pathlib import Path
import re

FIELD = re.compile(r'^\s*(apiVersion|kind)\s*:')


def candidates(directory):
    found = []
    for path in Path(directory).rglob('*'):
        if not path.is_file():
            continue
        name = path.name.lower()
        if name.startswith('dockerfile') or name.endswith('.dockerfile'):
            found.append(path)
        elif path.suffix.lower() in {'.yaml', '.yml'}:
            fields = set()
            with path.open(errors='replace') as stream:
                for line in stream:
                    match = FIELD.match(line)
                    if match:
                        fields.add(match.group(1))
                    if fields == {'apiVersion', 'kind'}:
                        found.append(path)
                        break
    return found
