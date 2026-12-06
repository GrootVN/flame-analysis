"""SQLite-backed queue and snapshots; one worker per application process."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
import uuid
from .workflows import selected_checks

TERMINAL = {"completed", "partial", "failed", "cancelled"}


def now():
    return datetime.now(timezone.utc).isoformat()


class Conflict(Exception):
    pass


def request_identity(config):
    # Coverage is generated metadata. Preserve retries of pre-multicheck requests.
    identity = {key: value for key, value in config.items() if key not in {"coverage", "analysisType", "analysisTypes"}}
    identity["analysisTypes"] = sorted(set(selected_checks(config)))
    identity.setdefault('inputType','repository')
    return identity


class Store:
    def __init__(self, directory):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / "flame.sqlite"
        self.lock = threading.RLock()
        with self.transaction() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, state TEXT, key TEXT UNIQUE, payload TEXT, document TEXT);
                CREATE TABLE IF NOT EXISTS events(sequence INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, type TEXT, created_at TEXT, message TEXT);
                CREATE INDEX IF NOT EXISTS events_scan ON events(scan_id, sequence);
            ''')

    @contextmanager
    def transaction(self):
        with self.lock:
            db = sqlite3.connect(self.path)
            db.row_factory = sqlite3.Row
            try:
                db.execute("BEGIN IMMEDIATE")
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise
            finally:
                db.close()

    def create(self, config, key):
        payload = json.dumps(config, sort_keys=True)
        with self.transaction() as db:
            old = db.execute("SELECT payload, document FROM scans WHERE key=?", (key,)).fetchone()
            if old:
                if request_identity(json.loads(old["payload"])) != request_identity(config):
                    raise Conflict("Idempotency key was already used for a different configuration")
                return json.loads(old["document"])
            document = {**config, "id": uuid.uuid4().hex, "state": "queued", "createdAt": now(),
                        "updatedAt": now(), "toolRuns": [], "findings": [], "warnings": []}
            db.execute("INSERT INTO scans VALUES(?,?,?,?,?)", (document["id"], "queued", key, payload, json.dumps(document)))
            self._event(db, document["id"], "state", "queued")
            return document

    def _event(self, db, scan_id, type, message):
        db.execute("INSERT INTO events(scan_id,type,created_at,message) VALUES(?,?,?,?)", (scan_id, type, now(), message))

    def get(self, scan_id):
        with self.transaction() as db:
            row = db.execute("SELECT document FROM scans WHERE id=?", (scan_id,)).fetchone()
            if row is None:
                raise KeyError(scan_id)
            return json.loads(row[0])

    def list(self, limit=50, offset=0, view="all"):
        with self.transaction() as db:
            if view == "latest":
                # Collapse before pagination; a running job must not hide its previous final result.
                query = """SELECT document FROM scans WHERE rowid IN (
                    SELECT MAX(rowid) FROM scans WHERE state IN ('completed','partial','failed')
                    GROUP BY LOWER(json_extract(document, '$.repository'))
                    ) ORDER BY rowid DESC LIMIT ? OFFSET ?"""
            elif view == "active":
                query = "SELECT document FROM scans WHERE state NOT IN ('completed','partial','failed','cancelled') ORDER BY rowid LIMIT ? OFFSET ?"
            else:
                query = "SELECT document FROM scans ORDER BY rowid DESC LIMIT ? OFFSET ?"
            rows = db.execute(query, (limit, offset)).fetchall()
            docs = [json.loads(row[0]) for row in rows]
            for doc in docs:
                doc["findingCount"] = len(doc.pop("findings"))
            return docs

    def update(self, scan_id, change):
        with self.transaction() as db:
            row = db.execute("SELECT document FROM scans WHERE id=?", (scan_id,)).fetchone()
            if row is None:
                raise KeyError(scan_id)
            doc = json.loads(row[0])
            before = doc["state"]
            change(doc)
            doc["updatedAt"] = now()
            db.execute("UPDATE scans SET state=?,document=? WHERE id=?", (doc["state"], json.dumps(doc), scan_id))
            if before != doc["state"]:
                self._event(db, scan_id, "state", doc["state"])
            return doc

    def event(self, scan_id, type, message):
        with self.transaction() as db:
            self._event(db, scan_id, type, message[:4000])

    def events(self, scan_id, after=0):
        with self.transaction() as db:
            return [dict(row) for row in db.execute("SELECT * FROM events WHERE scan_id=? AND sequence>? ORDER BY sequence LIMIT 500", (scan_id, after))]

    def recover(self):
        # Single-process deployment holds a filesystem lock before this runs.
        with self.transaction() as db:
            for row in db.execute("SELECT id,document FROM scans WHERE state NOT IN ('queued','completed','partial','failed','cancelled')").fetchall():
                doc = json.loads(row["document"])
                doc.update(state="failed", updatedAt=now())
                doc["warnings"].append("Application interrupted this scan. Start a new scan to retry.")
                db.execute("UPDATE scans SET state='failed',document=? WHERE id=?", (json.dumps(doc), row["id"]))
                self._event(db, row["id"], "state", "failed after application restart")

    def claim(self):
        with self.transaction() as db:
            row = db.execute("SELECT id,document FROM scans WHERE state='queued' ORDER BY rowid LIMIT 1").fetchone()
            if not row:
                return None
            doc = json.loads(row["document"])
            doc.update(state="preparing", updatedAt=now())
            db.execute("UPDATE scans SET state='preparing',document=? WHERE id=?", (json.dumps(doc), row["id"]))
            self._event(db, row["id"], "state", "preparing")
            return doc
