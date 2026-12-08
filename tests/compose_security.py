"""Exercise deployed API/worker filesystem and queue boundaries, not only YAML."""
import os
import subprocess


prefix=['docker','compose','-f','compose.yaml','-f','tests/compose.ci.yaml']


def inside(service,code):
    result=subprocess.run([*prefix,'exec','-T',service,'python','-'],input=code,text=True,capture_output=True)
    if result.returncode:
        raise AssertionError(f'{service} boundary check failed: {result.stdout}\n{result.stderr}')
    return result.stdout


print(inside('flame',r'''
import errno,os,sqlite3,json,time
from pathlib import Path
from flame.store import Store
assert os.geteuid()==10001
assert not Path('/var/run/docker.sock').exists()
for path in ('/app/forbidden','/advisories/forbidden','/flame-data/layout-v2.json','/flame-data/work/forbidden','/flame-data/artifacts/forbidden','/flame-data/worker-state/forbidden'):
 try:
  Path(path).write_text('must not be allowed')
 except OSError as error:
  assert error.errno in (errno.EACCES,errno.EPERM,errno.EROFS)
 else:
  raise AssertionError('API can write protected path: '+path)
try:
 Path('/flame-data/work').rename('/flame-data/moved-worker-root')
except PermissionError:
 pass
else:
 raise AssertionError('API can rename worker-owned root')
store=Store('/flame-data')
scan=store.create({'repository':'invalid/queue-contract','revision':'main','toolIds':['sh'],'subdirectory':'../escape'},'security-invalid-job')
deadline=time.monotonic()+10
while time.monotonic()<deadline:
 saved=store.get(scan['id'])
 if saved['state']=='failed': break
 time.sleep(.1)
assert saved['state']=='failed'
assert 'contract' in ' '.join(saved['warnings'])
for artifact in Path('/flame-data/artifacts').rglob('*.stdout'):
 try:
  with artifact.open('ab'): pass
 except PermissionError:
  continue
 raise AssertionError('API can modify raw scanner evidence')
print('PASS: API non-root, no Docker socket, read-only app, protected worker paths/raw outputs, malformed job fails closed')
''').strip())
print(inside('worker',r'''
import os,stat
from pathlib import Path
assert os.geteuid()==10002
assert stat.S_ISSOCK(Path('/var/run/docker.sock').stat().st_mode)
assert not os.getenv('FLAME_ACCESS_TOKEN')
assert Path('/flame-data/worker-state/heartbeat.json').stat().st_uid==10002
assert Path('/flame-data/work').stat().st_mode & 0o022 == 0
print('PASS: dedicated non-root worker has Docker authority, no web token, protected ownership')
''').strip())
