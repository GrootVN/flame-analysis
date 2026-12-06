"""Run only the reviewed local rule pack, without repository suppression files."""
import json
import ast
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def scan(target):
    target=Path(target)
    files=list(target.rglob('*.py'))
    if len(files)>2000 or sum(path.stat().st_size for path in files)>32*1024*1024:
        raise ValueError('Python data-flow input exceeds this profile\'s file/size budget')
    with tempfile.TemporaryDirectory(prefix='flame-model-') as temporary:
        stage=Path(temporary)
        input_errors=[];valid=[]
        for path in files:
            try: ast.parse(path.read_text())
            except (SyntaxError,UnicodeError,ValueError):
                input_errors.append({'file':str(path),'reason':'Python syntax is unsupported or malformed; this file was not assessed'})
                continue
            copied=stage/path.relative_to(target);copied.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,copied)
            valid.append(path)
        if not valid:
            return {'results':[],'errors':input_errors or [{'reason':'No supported Python inputs'}],'assessedFiles':0,'rulePack':'flame-python-web-v1'}
        env={**os.environ,'HOME':'/tmp','SEMGREP_SETTINGS_FILE':'/tmp/semgrep-settings.yaml'}
        result=subprocess.run(['semgrep','scan','--json','--quiet','--metrics=off','--disable-version-check',
            '--jobs=1','--timeout=20','--max-memory=768','--disable-nosem','--no-git-ignore','--no-rewrite-rule-ids',
            '--config','/opt/flame/python-web-taint.yaml',str(stage)],capture_output=True,text=True,env=env)
        data=json.loads(result.stdout)
        if result.returncode: raise ValueError('Semgrep did not complete the reviewed rule pack')
        def original(value):
            path=Path(value)
            if not path.is_absolute(): path=Path.cwd()/path
            return str(target/path.relative_to(stage))
        for row in data.get('results',[]): row['path']=original(row['path'])
        scanned=[original(path) for path in data.get('paths',{}).get('scanned',[])]
        errors=input_errors+list(data.get('errors',[]))
        for path in valid:
            if str(path) not in scanned: errors.append({'file':str(path),'reason':'Python file was not assessed by the rule pack'})
        return {'results':data.get('results',[]),'errors':errors,'assessedFiles':len(scanned),'rulePack':'flame-python-web-v1'}


if __name__=='__main__':
    try: json.dump(scan(sys.argv[1]),sys.stdout)
    except Exception as error:
        print(str(error) if isinstance(error,ValueError) else 'Python data-flow assessment could not complete',file=sys.stderr)
        sys.exit(2)
