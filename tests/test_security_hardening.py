import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from flame.app import create_app
from flame.data_layout import database_path
from flame.findings import parse_cppcheck
from flame.healthcheck import worker_healthy
from flame.initialize_data import initialize
from flame.job_contract import validate_job
from flame.store import Store
from flame.worker import Worker
from flame.worker_service import atomic_json


class XMLTests(unittest.TestCase):
    def test_dtd_entities_and_external_entities_are_rejected_before_expansion(self):
        cases=[
          '<!DOCTYPE results><results><errors/></results>',
          '<!DOCTYPE results [<!ENTITY a "small entity">]><results><errors><error id="x" msg="&a;"/></errors></results>',
          '<!DOCTYPE results [<!ENTITY a SYSTEM "file:///does-not-exist">]><results><errors>&a;</errors></results>',
          '<!DOCTYPE results [<!ENTITY a SYSTEM "https://example.invalid/test">]><results><errors>&a;</errors></results>']
        for xml in cases:
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                parse_cppcheck(xml)
        self.assertEqual(parse_cppcheck('<results><errors/></results>'),[])


class WorkerBoundaryTests(unittest.TestCase):
    def test_malformed_job_cannot_reach_github_filesystem_or_docker(self):
        with tempfile.TemporaryDirectory() as folder:
            store=Store(folder)
            job=store.create(dict(repository='owner/repo',revision='main',subdirectory='',language='cpp',toolIds=['cppcheck']), 'one')
            validate_job(job)
            for change in ({'id':'../../outside'}, {'subdirectory':'../outside'}, {'repository':'owner/repo/../../other'},
                           {'toolIds':['sh']}, {'toolIds':['bandit']}, {'analysisTypes':['runtime']}, {'expectedCommit':'a'*40}):
                with self.subTest(change=change), patch('flame.worker.GitHub') as github, patch('flame.runner.execute') as execute:
                    with self.assertRaises(ValueError): Worker(store).run(dict(job,**change))
                    github.assert_not_called(); execute.assert_not_called()
                    self.assertFalse((Path(folder)/'work').exists())

    def test_row_id_is_authoritative_and_worker_recovers_after_bad_queue_item(self):
        with tempfile.TemporaryDirectory() as folder:
            store=Store(folder)
            job=store.create(dict(repository='owner/repo',toolIds=['cppcheck']), 'one')
            store.update(job['id'],lambda d:d.update(id='../outside'))
            self.assertIsNone(store.claim())
            self.assertEqual(store.get(job['id'])['state'],'failed')
            good=store.create(dict(repository='owner/other',toolIds=['cppcheck']), 'two')
            self.assertEqual(store.claim()['id'],good['id'])

    def test_only_one_worker_can_perform_cleanup_or_execute_per_data_directory(self):
        with tempfile.TemporaryDirectory() as folder, patch('flame.runner.cleanup'):
            store=Store(folder); first=Worker(store); second=Worker(store)
            first.start()
            try:
                with self.assertRaises(RuntimeError): second.start()
            finally:
                first.close()
            third=Worker(store);third.start();third.close()

    def test_web_capability_endpoints_do_not_invoke_docker_and_stale_state_fails_closed(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ,{'FLAME_RUN_WORKER':'0'}), patch('flame.runner.image_id',side_effect=AssertionError('Web API must not invoke Docker')):
            state=Path(folder)/'worker-state';state.mkdir()
            atomic_json(state/'heartbeat.json',{'at':time.time(),'alive':True})
            atomic_json(state/'capabilities.json',{'at':time.time(),'tools':['cppcheck','flawfinder'],'image':'sha256:test'})
            with TestClient(create_app(folder,start_worker=False,access_token='test')) as client:
                headers={'Authorization':'Bearer test'}
                self.assertTrue(client.get('/api/tools',headers=headers).json()['tools'][0]['available'])
                with patch('flame.app.GitHub') as github:
                    github.return_value.resolve.return_value={'commit':'a'*40}
                    result=client.post('/api/validate',headers=headers,json={'repository':'owner/repo'})
                    self.assertTrue(result.json()['scannerAvailable'])
                atomic_json(state/'heartbeat.json',{'at':time.time()-100,'alive':True})
                self.assertFalse(any(t['available'] for t in client.get('/api/tools',headers=headers).json()['tools']))

    def test_worker_health_requires_fresh_live_worker_and_capability_report(self):
        with tempfile.TemporaryDirectory() as folder:
            state=Path(folder)/'worker-state';state.mkdir()
            atomic_json(state/'heartbeat.json',{'at':100,'alive':True})
            self.assertFalse(worker_healthy(folder,110))
            atomic_json(state/'capabilities.json',{'at':100,'tools':[]})
            self.assertTrue(worker_healthy(folder,110))
            self.assertFalse(worker_healthy(folder,200))
            atomic_json(state/'heartbeat.json',{'at':100,'alive':False})
            self.assertFalse(worker_healthy(folder,110))

    def test_migration_rejects_symlinks_before_any_ownership_change(self):
        with tempfile.TemporaryDirectory() as folder, patch('flame.initialize_data.os.chown') as chown:
            root=Path(folder)/'data';root.mkdir()
            (root/'escape').symlink_to(Path(folder))
            with self.assertRaises(ValueError): initialize(root)
            chown.assert_not_called()


class LayoutTests(unittest.TestCase):
    def test_legacy_database_moves_atomically_without_losing_reviews_or_reports(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as folder:
            old=Path(folder)/'flame.sqlite'
            with sqlite3.connect(old) as db:
                db.execute('CREATE TABLE marker(value TEXT)')
                db.execute("INSERT INTO marker VALUES('preserved')")
            path=database_path(folder)
            self.assertEqual(path,Path(folder)/'database/flame.sqlite')
            self.assertFalse(old.exists())
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute('SELECT value FROM marker').fetchone()[0],'preserved')
            self.assertEqual(database_path(folder),path)

    def test_live_process_lock_prevents_migration_and_preserves_legacy_file(self):
        import fcntl,sqlite3
        with tempfile.TemporaryDirectory() as folder:
            old=Path(folder)/'flame.sqlite'
            with sqlite3.connect(old) as db: db.execute('CREATE TABLE marker(value TEXT)')
            with (Path(folder)/'server.lock').open('w') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(RuntimeError): database_path(folder)
            self.assertTrue(old.exists())


    def test_initializer_backs_up_legacy_database_before_migration(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as folder, patch('flame.initialize_data.os.chown'):
            root=Path(folder)/'data';root.mkdir()
            with sqlite3.connect(root/'flame.sqlite') as db:
                db.execute('CREATE TABLE marker(value TEXT)')
                db.execute("INSERT INTO marker VALUES('preserved')")
            initialize(root)
            backups=list((root/'backups').glob('pre-layout-*.sqlite'))
            self.assertEqual(len(backups),1)
            with sqlite3.connect(backups[0]) as db:
                self.assertEqual(db.execute('SELECT value FROM marker').fetchone()[0],'preserved')
            self.assertTrue((root/'database/flame.sqlite').exists())


class AdvisoryDelegationTests(unittest.TestCase):
    def test_split_api_refresh_is_queued_and_never_spawns_docker_work(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ,{'FLAME_RUN_WORKER':'0'}), patch('flame.advisories.AdvisoryCatalog.refresh',side_effect=AssertionError('API must not launch refresh')):
            with TestClient(create_app(folder,start_worker=False,access_token='test')) as client:
                response=client.post('/api/advisories/refresh',headers={'Authorization':'Bearer test'})
                self.assertEqual(response.status_code,202)
                self.assertTrue(response.json()['updating'])
                store=client.app.state.store
                self.assertTrue(store.take_control('advisories_refresh'))
                self.assertFalse(store.take_control('advisories_refresh'))
                self.assertTrue(store.control_pending('advisories_refresh'))
                store.finish_control('advisories_refresh')
                self.assertFalse(store.control_pending('advisories_refresh'))

    def test_read_only_catalog_rejects_refresh(self):
        from flame.advisories import AdvisoryCatalog
        with tempfile.TemporaryDirectory() as folder:
            catalog=AdvisoryCatalog(folder,read_only=True)
            with self.assertRaises(ValueError):catalog.refresh()

    def test_update_mount_only_exposes_one_stage_not_published_database_versions(self):
        from flame.runner import advisory_stage_mount
        with patch.dict(os.environ,{'FLAME_ADVISORY_VOLUME':'test-advisories'}):
            mount=advisory_stage_mount('/advisories','a'*32)
            self.assertIn('volume-subpath=versions/'+'a'*32,mount)
            with self.assertRaises(ValueError):advisory_stage_mount('/advisories','../escape')


class DatabasePermissionTests(unittest.TestCase):
    def test_new_sqlite_database_is_explicitly_writable_by_the_shared_group(self):
        with tempfile.TemporaryDirectory() as folder:
            store=Store(folder)
            self.assertEqual(store.path.stat().st_mode & 0o777,0o660)
