"""Offline, atomic migration of the legacy SQLite location."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import sqlite3


@contextmanager
def exclusive_data(directory):
    locks=[]
    try:
        for name in ('server.lock','worker.lock'):
            path=Path(directory)/name
            if path.is_symlink():
                raise ValueError('Data locks cannot be symbolic links')
            handle=path.open('rb') if path.exists() else path.open('w+b')
            locks.append(handle)
            try:
                fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError('Stop the API and worker before migrating data')
        yield
    finally:
        for handle in reversed(locks):
            handle.close()


def locked_database_path(directory):
    directory=Path(directory)
    database=directory/'database'
    if database.is_symlink():
        raise ValueError('Database directory cannot be a symbolic link')
    database.mkdir(mode=0o770,exist_ok=True)
    old=directory/'flame.sqlite'
    current=database/'flame.sqlite'
    if current.is_symlink():
        raise ValueError('Database file cannot be a symbolic link')
    if old.exists():
        if old.is_symlink() or current.exists():
            raise RuntimeError('Ambiguous legacy database; preserving both locations')
        # Let SQLite recover any hot journal, flush WAL and close the old file
        # before the single same-filesystem rename. No partial copy can win.
        with sqlite3.connect(old,timeout=0) as db:
            mode=db.execute('PRAGMA journal_mode=DELETE').fetchone()[0]
            if mode.lower()!='delete':
                raise RuntimeError('Cannot quiesce legacy database')
        os.replace(old,current)
    return current


def database_path(directory):
    directory=Path(directory)
    if (directory/'flame.sqlite').exists():
        with exclusive_data(directory):
            return locked_database_path(directory)
    return locked_database_path(directory)
