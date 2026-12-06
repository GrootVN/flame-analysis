"""Opt-in real DB refresh plus repository checks; run inside the local app container."""
import os
import time
import uuid
import httpx

with httpx.Client(base_url=os.getenv('FLAME_TEST_URL','http://127.0.0.1:3000'),
                  headers={'Authorization':'Bearer '+os.environ['FLAME_ACCESS_TOKEN']},timeout=45) as client:
    response=client.post('/api/advisories/refresh');response.raise_for_status()
    deadline=time.monotonic()+360
    while time.monotonic()<deadline:
        status=client.get('/api/advisories');status.raise_for_status();status=status.json()
        if not status['updating']:break
        time.sleep(2)
    assert status['ready'],status
    response=client.post('/api/scans',headers={'Idempotency-Key':'repository-checks-'+uuid.uuid4().hex},json={
        'repository':'GrootVN/flame-analysis','revision':'feat/repository-analysis',
        'subdirectory':'tests/fixtures/scanners','language':'python',
        'analysisTypes':['source','secrets','iac','dependencies','semantic']})
    response.raise_for_status();scan=response.json();deadline=time.monotonic()+300
    while scan['state'] not in {'completed','partial','failed','cancelled'} and time.monotonic()<deadline:
        time.sleep(2);response=client.get('/api/scans/'+scan['id']);response.raise_for_status();scan=response.json()
    assert scan['state']=='completed',(scan['state'],scan.get('toolRuns'),scan.get('warnings'))
    assert len(scan['checkRuns'])==5 and all(row['state']=='completed' for row in scan['checkRuns'])
    response=client.get('/api/scans/'+scan['id']+'/findings');response.raise_for_status();findings=response.json()['items']
    rules={row['rule'] for row in findings}
    assert {'flame.python.request-to-sql','flame.python.request-to-file','B307','DS-0002'}.issubset(rules),rules
    dependency=[row for row in findings if any(obs['tool']=='trivy-vuln' for obs in row['observations'])]
    assert dependency and all('dependencies/vulnerable/' in row['path'] for row in dependency)
    assert not any(row['path'].endswith('python-web/clean.py') and row['rule'].startswith('flame.python') for row in findings)
    run=next(row for row in scan['toolRuns'] if row['tool']=='trivy-vuln')
    assert run['advisory']['sha256']==status['sha256'] and run['packages']>=2
    report=client.get('/api/scans/'+scan['id']+'/report?format=csv');report.raise_for_status()
    assert 'repository_inventory' in report.text and status['sha256'] in report.text
    print('PASS: real advisory DB refresh, five combined checks, vulnerable/clean dependency and data-flow cases, pinned DB provenance and CSV')
