"""SQLite-backed queue and snapshots; one worker per application process."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import hashlib
from pathlib import Path
import sqlite3
import threading
import uuid
from .data_layout import database_path
from .workflows import selected_checks
from .evidence import canonical, digest, artifact_manifest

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
        self.path = database_path(self.directory)
        self.lock = threading.RLock()
        with self.transaction() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, state TEXT, key TEXT UNIQUE, payload TEXT, document TEXT);
                CREATE TABLE IF NOT EXISTS events(sequence INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, type TEXT, created_at TEXT, message TEXT);
                CREATE INDEX IF NOT EXISTS events_scan ON events(scan_id, sequence);
                CREATE TABLE IF NOT EXISTS control_requests(name TEXT PRIMARY KEY, requested_at TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending');
                CREATE TABLE IF NOT EXISTS review_history(sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL, finding_id TEXT NOT NULL, record TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS reviews_finding ON review_history(scan_id, finding_id, sequence);
                CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, scan_id TEXT NOT NULL,
                    created_at TEXT NOT NULL, manifest TEXT NOT NULL, text TEXT NOT NULL, csv TEXT NOT NULL, hashes TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS reports_scan ON reports(scan_id, created_at);
                CREATE TRIGGER IF NOT EXISTS review_no_update BEFORE UPDATE ON review_history
                    BEGIN SELECT RAISE(ABORT, 'Review history is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS review_no_delete BEFORE DELETE ON review_history
                    BEGIN SELECT RAISE(ABORT, 'Review history is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS report_no_update BEFORE UPDATE ON reports
                    BEGIN SELECT RAISE(ABORT, 'Reports are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS report_no_delete BEFORE DELETE ON reports
                    BEGIN SELECT RAISE(ABORT, 'Reports are immutable'); END;
            ''')
            if 'state' not in {r[1] for r in db.execute('PRAGMA table_info(control_requests)')}:
                db.execute("ALTER TABLE control_requests ADD COLUMN state TEXT NOT NULL DEFAULT 'pending'")

    @contextmanager
    def transaction(self):
        with self.lock:
            if self.path.is_symlink() or self.path.parent.is_symlink():
                raise ValueError('Database paths cannot be symbolic links')
            db = sqlite3.connect(self.path)
            # SQLite creates a new file as 0644 before umask, so umask alone
            # cannot grant the shared API/worker group write access.
            if self.path.stat().st_uid==os.getuid():
                self.path.chmod(0o660)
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
            # Row identity is authoritative even if a compromised producer altered JSON.
            if doc.get('id') != row['id']:
                doc['id'] = row['id']
                doc['state'] = 'failed'
                doc['warnings'] = ['Persisted job identity is invalid']
                db.execute("UPDATE scans SET state='failed',document=? WHERE id=?",(json.dumps(doc),row['id']))
                self._event(db,row['id'],'state','failed invalid job identity')
                return None
            doc.update(state="preparing", updatedAt=now())
            db.execute("UPDATE scans SET state='preparing',document=? WHERE id=?", (json.dumps(doc), row["id"]))
            self._event(db, row["id"], "state", "preparing")
            return doc


    def review(self, scan_id, finding_id, status, note, version):
        # The existing shared token authenticates a workspace, not an individual.
        # Never accept a caller-supplied identity as an authenticated reviewer.
        with self.transaction() as db:
            row = db.execute("SELECT document FROM scans WHERE id=?", (scan_id,)).fetchone()
            if row is None:
                raise KeyError(scan_id)
            doc = json.loads(row[0])
            if doc['state'] not in TERMINAL:
                raise Conflict('Review is available after the scan finishes')
            finding = next((f for f in doc['findings'] if f['id'] == finding_id), None)
            if finding is None:
                raise KeyError(finding_id)
            previous = finding['review']
            if previous['version'] != version:
                raise Conflict('This review changed. Refresh before saving again.')
            current = dict(status=status, note=note, version=version + 1,
                           updatedAt=now(), reviewer='workspace owner')
            record = dict(previous=previous, current=current,
                          actor={'type': 'shared_workspace', 'id': 'workspace owner'})
            db.execute('INSERT INTO review_history(scan_id,finding_id,record) VALUES(?,?,?)',
                       (scan_id, finding_id, canonical(record)))
            finding['review'] = current
            doc['updatedAt'] = current['updatedAt']
            db.execute('UPDATE scans SET document=? WHERE id=?', (canonical(doc), scan_id))
            self._event(db, scan_id, 'review', f"Review version {current['version']} recorded for {finding_id}")
            return current

    def reviews(self, scan_id, finding_id, after=0, limit=100):
        doc = self.get(scan_id)
        if not any(f['id'] == finding_id for f in doc['findings']):
            raise KeyError(finding_id)
        with self.transaction() as db:
            return [dict(sequence=r['sequence'], **json.loads(r['record'])) for r in db.execute(
                'SELECT sequence,record FROM review_history WHERE scan_id=? AND finding_id=? AND sequence>? ORDER BY sequence LIMIT ?',
                (scan_id, finding_id, after, limit))]

    def save_report(self, scan_id):
        from .findings import export_report
        with self.transaction() as db:
            row = db.execute('SELECT document FROM scans WHERE id=?', (scan_id,)).fetchone()
            if row is None:
                raise KeyError(scan_id)
            scan = json.loads(row[0])
            if scan['state'] not in TERMINAL:
                raise Conflict('Reports are available after the scan finishes')
            history = [dict(sequence=r['sequence'], findingId=r['finding_id'], **json.loads(r['record']))
                       for r in db.execute('SELECT sequence,finding_id,record FROM review_history WHERE scan_id=? ORDER BY sequence', (scan_id,))]
            manifest = dict(schemaVersion='flame-evidence-v1', scan=scan, reviewHistory=history,
                            artifacts=artifact_manifest(self.directory, scan),
                            assurance='Unsigned scan evidence; no certification or individual reviewer identity')
            report_id = digest(manifest)
            saved = {**scan, 'evidenceId': report_id}
            text, csv = export_report(saved, 'text'), export_report(saved, 'csv')
            hashes = canonical({kind: hashlib.sha256(value.encode()).hexdigest() for kind, value in [('text', text), ('csv', csv)]})
            db.execute('INSERT OR IGNORE INTO reports VALUES(?,?,?,?,?,?,?)',
                       (report_id, scan_id, now(), canonical(manifest), text, csv, hashes))
        return self.report(scan_id, report_id)

    def report(self, scan_id, report_id):
        with self.transaction() as db:
            row = db.execute('SELECT * FROM reports WHERE id=? AND scan_id=?', (report_id, scan_id)).fetchone()
            if row is None:
                raise KeyError(report_id)
            result = dict(row)
        if hashlib.sha256(result['manifest'].encode()).hexdigest() != report_id:
            raise Conflict('Evidence manifest digest mismatch')
        # Verify saved bytes, without rerendering with a future application version.
        manifest = json.loads(result['manifest'])
        hashes = json.loads(result['hashes'])
        if any(hashlib.sha256(result[kind].encode()).hexdigest() != hashes[kind] for kind in ('text', 'csv')):
            raise Conflict('Evidence rendering mismatch')
        result['manifest'] = manifest
        return result

    def reports(self, scan_id, limit=50, offset=0):
        self.get(scan_id)
        with self.transaction() as db:
            return [dict(r) for r in db.execute('SELECT id,created_at FROM reports WHERE scan_id=? ORDER BY rowid DESC LIMIT ? OFFSET ?',
                                               (scan_id, limit, offset))]


    def request_control(self, name):
        if name!='advisories_refresh': raise ValueError('Unsupported worker operation')
        with self.transaction() as db:
            db.execute("INSERT OR IGNORE INTO control_requests(name,requested_at,state) VALUES(?,?,'pending')",(name,now()))
            self._event(db,'worker-control','control',name+' requested by shared workspace')

    def control_pending(self, name):
        with self.transaction() as db:
            return db.execute('SELECT 1 FROM control_requests WHERE name=?',(name,)).fetchone() is not None

    def take_control(self, name):
        if name!='advisories_refresh': raise ValueError('Unsupported worker operation')
        with self.transaction() as db:
            return bool(db.execute("UPDATE control_requests SET state='running' WHERE name=? AND state='pending'",(name,)).rowcount)


    def finish_control(self, name):
        if name!='advisories_refresh': raise ValueError('Unsupported worker operation')
        with self.transaction() as db:
            db.execute("DELETE FROM control_requests WHERE name=? AND state='running'",(name,))

    def recover_control(self):
        with self.transaction() as db:
            db.execute("UPDATE control_requests SET state='pending' WHERE state='running'")
