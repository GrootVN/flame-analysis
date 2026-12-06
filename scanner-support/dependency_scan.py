"""Offline advisory checks over validated, resolved npm lockfiles only."""
from datetime import datetime,timezone,timedelta
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from dependency_inputs import assessment


def scan(target,cache):
    locks,errors=assessment(target)
    if not locks:
        return {'results':[],'errors':errors or [{'reason':'No resolved supported lockfiles found'}],'assessedFiles':0,'packages':0}
    metadata=json.loads((Path(cache)/'db'/'metadata.json').read_text())
    stamp=datetime.fromisoformat(metadata['UpdatedAt'].replace('Z','+00:00'))
    if stamp.tzinfo is None or datetime.now(timezone.utc)-stamp>timedelta(hours=48):
        raise ValueError('Advisory database is stale or invalid')
    results,assessed,packages=[],0,0
    # Scan trusted copies of supported lockfiles only; no repository ignore/config files are loaded.
    for lock in locks:
        with tempfile.TemporaryDirectory(prefix='flame-lock-') as temporary:
            stage=Path(temporary)
            source=Path(lock['path'])
            shutil.copyfile(source,stage/'package-lock.json')
            shutil.copyfile(source.with_name('package.json'),stage/'package.json')
            process=subprocess.run(['trivy','fs','--config=','--ignorefile=','--scanners','vuln',
                '--pkg-types','library','--include-dev-deps','--offline-scan','--skip-db-update','--skip-java-db-update',
                '--skip-version-check','--disable-telemetry','--cache-backend','memory','--cache-dir',cache,
                '--format','json','--list-all-pkgs','--exit-code','0',str(stage)],capture_output=True,text=True)
            if process.returncode: raise ValueError('Offline dependency assessment failed; no clean result was produced')
            report=json.loads(process.stdout)
            recognized=[row for row in report.get('Results') or [] if row.get('Class')=='lang-pkgs' and row.get('Type')=='npm']
            actual=sum(len(row.get('Packages') or []) for row in recognized)
            actual_identities={(pkg.get('Name'),pkg.get('Version')) for row in recognized for pkg in row.get('Packages') or []}
            expected_identities={(pkg['name'],pkg['version']) for pkg in lock['identities']}
            if not expected_identities.issubset(actual_identities):
                errors.append({'file':str(source),'reason':'Trivy did not assess every locked package; coverage is incomplete'})
            if recognized or lock['packages']==0:
                assessed+=1;packages+=actual
            else:
                errors.append({'file':str(source),'reason':'Supported lockfile was not recognized by Trivy'})
            for row in recognized:
                row['Target']=str(source);results.append(row)
            for line in process.stderr.splitlines():
                if '\tERROR\t' in line or '\tWARN\t' in line:
                    errors.append({'file':str(source),'reason':'Trivy reported dependency processing diagnostics','message':line[:2000]})
    return {'results':results,'errors':errors,'assessedFiles':assessed,'packages':packages,'database':metadata}


if __name__=='__main__':
    try: json.dump(scan(sys.argv[1],sys.argv[2]),sys.stdout)
    except Exception:
        print('Offline dependency assessment could not complete. Refresh the database and inspect supported lockfiles.',file=sys.stderr)
        sys.exit(2)
