"""Static repository inventory; never import or execute repository code."""
import ast
from collections import Counter
import json
from pathlib import Path
from .dependency_inputs import assessment

EXTENSIONS = {'.py':'Python','.js':'JavaScript','.jsx':'JavaScript','.ts':'TypeScript','.tsx':'TypeScript',
              '.c':'C/C++','.cpp':'C/C++','.h':'C/C++','.sh':'Shell','.go':'Go','.rs':'Rust','.java':'Java','.cs':'C#'}
PYTHON_FRAMEWORKS = {'fastapi':'FastAPI','flask':'Flask','django':'Django'}


def inventory(directory, root=None):
    root = root or directory
    languages,frameworks,notes = Counter(),set(),[]
    for path in directory.rglob('*'):
        if not path.is_file(): continue
        if path.suffix.lower() in EXTENSIONS: languages[EXTENSIONS[path.suffix.lower()]] += 1
        if path.suffix == '.py':
            if path.stat().st_size > 1024*1024:
                notes.append(f'{path.relative_to(root)}: too large for framework inventory');continue
            try:
                tree=ast.parse(path.read_text(errors='replace'))
                for node in ast.walk(tree):
                    names = [alias.name for alias in node.names] if isinstance(node,ast.Import) else [node.module or ''] if isinstance(node,ast.ImportFrom) else []
                    frameworks.update(PYTHON_FRAMEWORKS[name.split('.')[0]] for name in names if name.split('.')[0] in PYTHON_FRAMEWORKS)
            except (SyntaxError,ValueError): notes.append(f'{path.relative_to(root)}: Python could not be parsed for inventory')
        if path.name == 'package.json' and path.stat().st_size < 1024*1024:
            try:
                data=json.loads(path.read_text()); dependencies={**data.get('dependencies',{}),**data.get('devDependencies',{})}
                frameworks.update(label for name,label in {'react':'React','next':'Next.js','express':'Express','vue':'Vue','@angular/core':'Angular'}.items() if name in dependencies)
            except (ValueError,TypeError,AttributeError): notes.append(f'{path.relative_to(root)}: package manifest could not be inventoried')
    locks,errors=assessment(directory)
    def relative(path): return str(Path(path).relative_to(root))
    return {'languages':[{'name':name,'files':count} for name,count in sorted(languages.items())],
            'frameworks':sorted(frameworks),'resolvedLocks':[{'path':relative(row['path']),'packages':row['packages']} for row in locks],
            'dependencyGaps':[dict(row,file=relative(row['file'])) for row in errors], 'notes':notes,
            'scope':'File/import inventory only; framework presence is a hint, not a complete application model.'}
