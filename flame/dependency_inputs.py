"""Bounded dependency inputs shared by the app and offline scanner wrapper."""
import json
from pathlib import Path
import re

EXACT = re.compile(r'^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$')
MANIFESTS = {'package.json','package-lock.json','npm-shrinkwrap.json','yarn.lock','pnpm-lock.yaml',
             'poetry.lock','uv.lock','pyproject.toml','Pipfile','Pipfile.lock','Cargo.toml','Cargo.lock','go.mod','go.sum',
             'pom.xml','build.gradle','build.gradle.kts','Gemfile','Gemfile.lock','composer.json','composer.lock','packages.lock.json'}


def inputs(directory):
    return [p for p in Path(directory).rglob('*') if p.is_file() and
            (p.name in MANIFESTS or p.suffix in {'.csproj','.fsproj'} or (p.name.startswith('requirements') and p.suffix in {'.txt','.in'}))]


def lock_inventory(path):
    data = json.loads(path.read_text())
    if data.get('lockfileVersion') not in {2,3} or not isinstance(data.get('packages'),dict):
        raise ValueError('Only npm package-lock v2/v3 with a resolved packages map is supported')
    packages = data['packages']
    versions = {}; identities=set()
    for location,pkg in packages.items():
        if not location: continue
        if not isinstance(pkg,dict) or pkg.get('link') or not EXACT.fullmatch(str(pkg.get('version',''))):
            raise ValueError('A package has a linked, missing or unsupported resolved version')
        versions[location] = pkg['version']
        identities.add((pkg.get('name') or location.rsplit('node_modules/',1)[-1],pkg['version']))
    root = packages.get('',{})
    manifest = path.with_name('package.json')
    if not manifest.is_file(): raise ValueError('Matching package.json is required to check lockfile consistency')
    declared = json.loads(manifest.read_text())
    for group in ('dependencies','devDependencies','optionalDependencies'):
        if (declared.get(group) or {}) != (root.get(group) or {}):
            raise ValueError('package.json and package-lock root requirements differ; regenerate the lockfile')
    for location,pkg in packages.items():
        for dependency in (pkg.get('dependencies') or {}):
            parent = location
            while True:
                candidate = (parent+'/' if parent else '')+'node_modules/'+dependency
                if candidate in versions: break
                if not parent: raise ValueError('A required dependency is missing from the resolved packages map')
                parent = parent.rsplit('/node_modules/',1)[0] if '/node_modules/' in parent else ''
    return {'packages':len(identities),'locations':sorted(versions),
            'identities':[{'name':name,'version':version} for name,version in sorted(identities)]}


def assessment(directory):
    files = inputs(directory)
    locks,errors = [],[]
    supported_dirs = {p.parent for p in files if p.name == 'package-lock.json'}
    for path in files:
        if path.name == 'package-lock.json':
            try: locks.append({'path':str(path),**lock_inventory(path)})
            except (ValueError,TypeError,AttributeError,OSError) as error:
                errors.append({'file':str(path),'reason':str(error)})
        elif path.name == 'package.json' and path.parent in supported_dirs:
            continue
        else:
            errors.append({'file':str(path),'reason':'Unresolved or unsupported dependency input. This release assesses npm package-lock v2/v3 only; other ecosystems need later integration.'})
    return locks,errors
