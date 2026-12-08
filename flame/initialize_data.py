"""One-shot ownership migration; never mounts or accesses Docker's socket."""
import os
from pathlib import Path
import stat
import datetime
import sqlite3
import json
from .data_layout import exclusive_data, locked_database_path

API_UID = 10001
WORKER_UID = 10002
GROUP = 10001
PROTECTED = {'work', 'artifacts', 'worker-state'}
MARKER = 'layout-v2.json'


def layout_ready(root):
    try:
        marker=root/MARKER
        info=marker.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=0 or info.st_mode & 0o022:
            return False
        if json.loads(marker.read_text())!={'layoutVersion':2}:
            return False
        info=root.lstat()
        if info.st_uid!=0 or info.st_gid!=GROUP or stat.S_IMODE(info.st_mode)!=0o1770:
            return False
        for name in PROTECTED | {'database'}:
            info=(root/name).lstat()
            owner=API_UID if name=='database' else WORKER_UID
            mode=0o770 if name=='database' else 0o750
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=owner or info.st_gid!=GROUP or stat.S_IMODE(info.st_mode)!=mode:
                return False
        return not (root/'database/flame.sqlite').is_symlink()
    except (OSError,ValueError,TypeError):
        return False


def initialize_locked(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if root.is_symlink():
        raise ValueError('Data root cannot be a symbolic link')
    for base, directories, files in os.walk(root, followlinks=False):
        for name in directories + files:
            path = Path(base) / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or (not stat.S_ISDIR(info.st_mode) and not stat.S_ISREG(info.st_mode)) or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
                raise ValueError('Data migration rejects links and special files')
    if (root/'flame.sqlite').is_file():
        backups=root/'backups'
        backups.mkdir(mode=0o750,exist_ok=True)
        name='pre-layout-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.sqlite'
        with sqlite3.connect(root/'flame.sqlite') as source, sqlite3.connect(backups/name) as target:
            source.backup(target)
        print('Legacy database backup saved before migration')
    locked_database_path(root)
    for name in PROTECTED:
        (root/name).mkdir(exist_ok=True)
    for base, directories, files in os.walk(root, followlinks=False):
        for name in directories + files:
            path = Path(base)/name
            relative = path.relative_to(root)
            if relative.parts==(MARKER,):
                continue
            protected = relative.parts[0] in PROTECTED or relative.parts[0]=='worker.lock'
            owner = WORKER_UID if protected else API_UID
            os.chown(path, owner, GROUP, follow_symlinks=False)
            os.chmod(path, (0o770 if relative.parts[0]=='database' else 0o750) if path.is_dir() else 0o640 if protected else 0o660)
    # Sticky parent prevents API UID from renaming worker-owned roots. The worker
    # and API share write access only where SQLite's transaction files require it.
    os.chown(root, 0, GROUP)
    os.chmod(root, 0o1770)
    temporary=root/(MARKER+'.tmp')
    temporary.write_text(json.dumps({'layoutVersion':2}),encoding='utf-8')
    os.chown(temporary,0,GROUP)
    os.chmod(temporary,0o640)
    os.replace(temporary,root/MARKER)


def initialize(root):
    root=Path(root)
    root.mkdir(parents=True,exist_ok=True)
    if root.is_symlink():
        raise ValueError('Data root cannot be a symbolic link')
    if layout_ready(root):
        return
    with exclusive_data(root):
        initialize_locked(root)


def initialize_advisories(root, data):
    root=Path(root)
    root.mkdir(parents=True,exist_ok=True)
    if root.is_symlink(): raise ValueError('Advisory root cannot be a symbolic link')
    if root.stat().st_uid==WORKER_UID and root.stat().st_gid==GROUP and stat.S_IMODE(root.stat().st_mode)==0o755:
        return
    with exclusive_data(data):
        for base,dirs,files in os.walk(root,followlinks=False):
            for name in dirs+files:
                path=Path(base)/name
                info=path.lstat()
                if stat.S_ISLNK(info.st_mode) or (stat.S_ISREG(info.st_mode) and info.st_nlink!=1):
                    raise ValueError('Advisory migration rejects links')
                os.chown(path,WORKER_UID,GROUP,follow_symlinks=False)
                os.chmod(path,0o755 if path.is_dir() else 0o644)
        os.chown(root,WORKER_UID,GROUP)
        os.chmod(root,0o755)


if __name__ == '__main__':
    data=os.getenv('FLAME_DATA_DIR','/flame-data')
    initialize(data)
    if os.getenv('FLAME_ADVISORY_DIR'):
        initialize_advisories(os.environ['FLAME_ADVISORY_DIR'],data)
