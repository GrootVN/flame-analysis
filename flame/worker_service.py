"""Docker-capable execution service, without an HTTP listener or API token."""
import json
import os
from pathlib import Path
import signal
import tempfile
import threading
import time

from . import runner
from .store import Store
from .worker import Worker
from .advisories import AdvisoryCatalog


def atomic_json(path, value):
    path.parent.mkdir(mode=0o750,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile('w',dir=path.parent,delete=False,encoding='utf-8') as output:
        temporary=Path(output.name)
        try:
            os.fchmod(output.fileno(),0o640)
            json.dump(value,output)
            output.flush()
            os.fsync(output.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary,path)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    os.umask(0o007)
    store=Store(os.getenv('FLAME_DATA_DIR','/flame-data'))
    state=store.directory/'worker-state'
    stop=threading.Event()
    catalog=AdvisoryCatalog(os.getenv('FLAME_ADVISORY_DIR') or store.directory/'advisories')
    worker=Worker(store,advisories=catalog)
    for signum in (signal.SIGTERM,signal.SIGINT):
        signal.signal(signum,lambda *args:stop.set())
    worker.start()
    store.recover_control()
    runner.docker('rm','-f',catalog.container)
    refreshed=0
    try:
        while not stop.is_set():
            if not worker.thread.is_alive():
                raise RuntimeError('Scanner worker stopped unexpectedly')
            if store.take_control('advisories_refresh'):
                catalog.refresh()
            advisory_status=catalog.status()
            atomic_json(state/'advisories.json',{'at':time.time(),'status':advisory_status})
            if not advisory_status['updating']:
                store.finish_control('advisories_refresh')
            atomic_json(state/'heartbeat.json',{'at':time.time(),'alive':True})
            if time.monotonic()-refreshed>20:
                image=runner.image_id()
                try:
                    installed=sorted(runner.available_tools(image)) if image else []
                except (ValueError,OSError):
                    installed=[]
                atomic_json(state/'capabilities.json',{'at':time.time(),'image':image,'tools':installed})
                refreshed=time.monotonic()
            stop.wait(3)
    finally:
        atomic_json(state/'heartbeat.json',{'at':time.time(),'alive':False})
        try:
            worker.close()
        finally:
            catalog.close()


if __name__=='__main__':
    main()
