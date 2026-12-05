"""Verify the containerized app can launch real scanners through the shared volume."""
import argparse
import os
from pathlib import Path
import time
import uuid

import httpx

parser = argparse.ArgumentParser()
parser.add_argument('--existing', action='store_true', help='Verify saved results after a restart without creating a scan')
args = parser.parse_args()
token = os.getenv('FLAME_ACCESS_TOKEN','')
if not token and Path('.env').is_file():
    for line in Path('.env').read_text(encoding='utf-8-sig').splitlines():
        key,separator,value = line.partition('=')
        if separator and key.strip() == 'FLAME_ACCESS_TOKEN': token=value.strip().strip('\"\'')
if not token: raise SystemExit('Set FLAME_ACCESS_TOKEN or use the .env created by Start-Flame.ps1')
with httpx.Client(base_url=os.getenv('FLAME_TEST_URL','http://127.0.0.1:3000'),
                  headers={'Authorization':'Bearer '+token},timeout=40) as client:
    if args.existing:
        response=client.get('/api/scans?view=latest');response.raise_for_status()
        scan=next(row for row in response.json()['items'] if row['repository']=='GrootVN/flame-analysis')
    else:
        response=client.get('/api/tools');response.raise_for_status()
        assert all(tool['available'] for tool in response.json()['tools']), 'Build the scanner image first'
        response=client.post('/api/scans',headers={'Idempotency-Key':'compose-'+uuid.uuid4().hex},json={
            'repository':'GrootVN/flame-analysis','revision':'feat/repository-analysis',
            'subdirectory':'tests/fixtures/scanners','analysisTypes':['source','secrets','iac'],'language':'python'})
        response.raise_for_status();scan=response.json()
    deadline=time.monotonic()+240
    while scan['state'] not in {'completed','partial','failed','cancelled'} and time.monotonic()<deadline:
        time.sleep(1)
        response=client.get('/api/scans/'+scan['id']);response.raise_for_status();scan=response.json()
    assert scan['state']=='completed', (scan['state'],scan.get('toolRuns'),scan.get('warnings'))
    assert len(scan['checkRuns'])==3 and all(row['state']=='completed' for row in scan['checkRuns'])
    response=client.get('/api/scans/'+scan['id']+'/findings');response.raise_for_status()
    rules={row['rule'] for row in response.json()['items']}
    assert {'B307','DS-0002'}.issubset(rules),rules
    report=client.get('/api/scans/'+scan['id']+'/report?format=csv');report.raise_for_status()
    assert 'source,secrets,iac' in report.text
    print('PASS: local Docker app, three real scanners, isolated shared-volume checkout, findings and CSV'+
          (' retained after restart' if args.existing else ''))
