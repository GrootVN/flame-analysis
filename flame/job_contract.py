"""Validate persisted jobs again before the Docker-privileged worker consumes them."""
import re
from .github import repository_name, validate_scope
from .runner import TOOLS, LANGUAGES
from .workflows import selected_checks, WORKFLOWS


def validate_job(scan):
    if not re.fullmatch(r'[0-9a-f]{32}', scan.get('id', '')):
        raise ValueError('Invalid scan identifier')
    repository = scan.get('repository', '')
    if not isinstance(repository, str) or repository_name(repository) != repository:
        raise ValueError('Invalid persisted repository')
    scope = scan.get('subdirectory', '')
    if not isinstance(scope, str) or len(scope) > 500 or validate_scope(scope) != scope:
        raise ValueError('Invalid persisted scan directory')
    revision = scan.get('revision', '')
    if not isinstance(revision, str) or len(revision) > 200 or any(ord(c) < 32 for c in revision):
        raise ValueError('Invalid persisted revision')
    types = selected_checks(scan)
    if not isinstance(types, list) or not 1 <= len(types) <= 5 or any(k not in WORKFLOWS or not WORKFLOWS[k]['available'] for k in types):
        raise ValueError('Invalid persisted check selection')
    tools = scan.get('toolIds', [])
    if not isinstance(tools, list) or not 1 <= len(tools) <= len(TOOLS) or any(t not in TOOLS for t in tools) or len(set(tools)) != len(tools):
        raise ValueError('Invalid persisted scanner selection')
    language = scan.get('language', 'cpp')
    if any(kind in types for kind in ('source','semantic')) and language not in LANGUAGES:
        raise ValueError('Invalid persisted source language')
    if any(TOOLS[t]['analysisType'] not in types or (TOOLS[t]['language'] is not None and TOOLS[t]['language']!=language) for t in tools):
        raise ValueError('Incompatible persisted scanner selection')
    if any(not any(TOOLS[t]['analysisType']==kind for t in tools) for kind in types):
        raise ValueError('Missing required scanner')
    if scan.get('inputType','repository')!='repository':
        raise ValueError('Unsupported persisted input type')
    expected = scan.get('expectedCommit')
    if expected is not None and (not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{40}', expected) or revision != expected):
        raise ValueError('Invalid required commit')
