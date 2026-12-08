"""Controlled, immutable Trivy DB refresh; offline scans pin one published version."""
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import uuid


def utc(value):
    parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    if parsed.tzinfo is None: raise ValueError('Database timestamps must include a timezone')
    return parsed.astimezone(timezone.utc)


def sha256(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''): digest.update(block)
    return digest.hexdigest()


class AdvisoryCatalog:
    def __init__(self, root=None, read_only=False):
        self.root=Path(root or os.getenv('FLAME_ADVISORY_DIR','.flame/advisories')).resolve()
        self.read_only=read_only
        if not read_only:
            existed=self.root.exists()
            self.root.mkdir(mode=0o755,parents=True,exist_ok=True)
            if not existed: self.root.chmod(0o755)
            (self.root/'versions').mkdir(mode=0o755,exist_ok=True)
            (self.root/'versions').chmod(0o755)
        self.lock=threading.RLock()
        self.thread=None;self.error=None;self.pins=set()
        self.container='flame-db-refresh-'+hashlib.sha256((str(self.root)+os.getenv('FLAME_ADVISORY_VOLUME','')).encode()).hexdigest()[:12]

    def current(self, verify=False):
        try:
            record=json.loads((self.root/'current.json').read_text())
            ident=record['id']
            if not isinstance(ident,str) or len(ident)!=32 or any(c not in '0123456789abcdef' for c in ident):
                raise ValueError('Invalid database version identity')
            directory=self.root/'versions'/ident
            metadata=json.loads((directory/'db'/'metadata.json').read_text())
            database=directory/'db'/'trivy.db'
            if metadata.get('Version')!=2 or not database.is_file() or database.stat().st_size==0:
                raise ValueError('Database files missing or unsupported')
            now=datetime.now(timezone.utc)
            updated=utc(metadata['UpdatedAt']); next_update=utc(metadata['NextUpdate'])
            if updated>now+timedelta(minutes=5) or next_update<updated:
                raise ValueError('Invalid database update times')
            if metadata['UpdatedAt']!=record['updatedAt']:
                raise ValueError('Database metadata does not match the published record')
            fresh=now-updated<=timedelta(hours=48) and now<=next_update+timedelta(hours=24)
            if verify and sha256(database)!=record['sha256']:
                raise ValueError('Database checksum mismatch')
            return {**record,'ready':fresh,'status':'ready' if fresh else 'stale','path':str(directory),
                    'maxAgeHours':48,'reason':'' if fresh else 'Advisory database is stale; refresh before dependency checks.'}
        except (OSError,ValueError,KeyError,TypeError,AttributeError) as error:
            return {'ready':False,'status':'missing','reason':str(error),'maxAgeHours':48}

    def status(self):
        with self.lock:
            result=self.current()
            result.pop('path',None)
            return {**result,'updating':bool(self.thread and self.thread.is_alive()),'lastError':self.error}

    @contextmanager
    def pin(self):
        with self.lock:
            record=self.current(verify=True)
            if not record['ready']: raise ValueError(record.get('reason') or 'Refresh the advisory database first')
            self.pins.add(record['id'])
        try: yield record
        finally:
            with self.lock: self.pins.discard(record['id'])

    def refresh(self):
        if self.read_only: raise ValueError('Advisory refresh must be queued to the worker')
        with self.lock:
            if self.thread and self.thread.is_alive(): return self.status()
            self.error=None
            self.thread=threading.Thread(target=self._refresh,daemon=True)
            self.thread.start()
            return self.status()

    def _refresh(self):
        from . import runner
        ident=uuid.uuid4().hex
        stage=self.root/'versions'/ident
        try:
            image=runner.image_id()
            if not image: raise ValueError('Build the scanner image before refreshing advisories')
            stage.mkdir(parents=True);stage.chmod(0o777)
            mounted=runner.advisory_stage_mount(self.root,ident)
            result=subprocess.run(['docker','run','--rm','--name',self.container,'--user','0:0',
                '--read-only','--cap-drop=ALL','--cap-add=CHOWN','--security-opt=no-new-privileges','--memory=512m','--cpus=1','--pids-limit=64',
                '--tmpfs','/tmp:rw,noexec,nosuid,size=64m','-e','TMPDIR=/advisories','--mount',mounted,image,'sh','-c',
                'trivy image --download-db-only --db-repository ghcr.io/aquasecurity/trivy-db:2 --cache-dir "$1" --skip-version-check --disable-telemetry && chmod -R a+rX "$1"/db && chown -R "$2:$3" "$1"',
                'flame-update','/advisories',str(os.getuid()),str(os.getgid())],
                capture_output=True,text=True,timeout=300)
            if result.returncode: raise ValueError('Database download failed. Check registry/network access and retry.')
            metadata=json.loads((stage/'db'/'metadata.json').read_text())
            database=stage/'db'/'trivy.db'
            if metadata.get('Version')!=2 or not database.is_file() or database.stat().st_size==0:
                raise ValueError('Downloaded database is missing or has an unsupported schema')
            record={'id':ident,'updatedAt':metadata['UpdatedAt'],'nextUpdate':metadata['NextUpdate'],
                    'downloadedAt':datetime.now(timezone.utc).isoformat(),'sha256':sha256(database),
                    'source':'ghcr.io/aquasecurity/trivy-db:2','scannerImage':image}
            utc(record['updatedAt']);utc(record['nextUpdate'])
            now=datetime.now(timezone.utc)
            if (utc(record['updatedAt'])>now+timedelta(minutes=5) or now-utc(record['updatedAt'])>timedelta(hours=48)
                    or utc(record['nextUpdate'])<utc(record['updatedAt']) or now>utc(record['nextUpdate'])+timedelta(hours=24)):
                raise ValueError('The downloaded advisory metadata is stale or invalid; the previous database was preserved')
            stage.chmod(0o755)
            with self.lock:
                temporary=self.root/'current.tmp';temporary.write_text(json.dumps(record));temporary.replace(self.root/'current.json')
                # One previous version plus pins permits safe refresh during an offline scan.
                try:
                    versions=sorted((self.root/'versions').iterdir(),key=lambda p:p.stat().st_mtime,reverse=True)
                    keep={p.name for p in versions[:2]} | self.pins | {ident}
                    for path in versions:
                        if path.name not in keep: shutil.rmtree(path,ignore_errors=True)
                except OSError:
                    pass  # Retention cleanup cannot invalidate a successfully published database.
        except Exception as error:
            self.error=str(error) if isinstance(error,(ValueError,subprocess.TimeoutExpired)) else 'Advisory refresh failed; the previous published database was preserved.'
            shutil.rmtree(stage,ignore_errors=True)
        finally:
            try: runner.docker('rm','-f',self.container)
            except Exception: pass

    def close(self):
        if self.thread and self.thread.is_alive():
            from . import runner
            runner.docker('rm','-f',self.container)
            self.thread.join(timeout=5)
