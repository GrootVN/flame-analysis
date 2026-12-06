"""Image-level service health checks; no credentials are printed or required."""
import json
import os
from pathlib import Path
import sys
import time
import urllib.request


def worker_healthy(directory, clock=None):
    try:
        data=json.loads((Path(directory)/'worker-state'/'heartbeat.json').read_text())
        age=(time.time() if clock is None else clock)-data['at']
        capabilities=json.loads((Path(directory)/'worker-state'/'capabilities.json').read_text())
        capability_age=(time.time() if clock is None else clock)-capabilities['at']
        return data.get('alive') is True and 0 <= age < 45 and 0 <= capability_age < 90
    except (OSError, ValueError, KeyError, TypeError):
        return False


if __name__ == '__main__':
    if len(sys.argv)>1 and sys.argv[1]=='docker-gid':
        print(os.stat('/var/run/docker.sock').st_gid)
        raise SystemExit(0)
    if len(sys.argv)>1 and sys.argv[1]=='worker':
        raise SystemExit(0 if worker_healthy(os.getenv('FLAME_DATA_DIR','/flame-data')) else 1)
    with urllib.request.urlopen('http://127.0.0.1:'+os.getenv('PORT','3000')+'/',timeout=5) as response:
        raise SystemExit(0 if response.status==200 else 1)
