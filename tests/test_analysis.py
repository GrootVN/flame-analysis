import csv
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from flame.app import create_app
from flame.findings import consolidate, export_report, parse_cppcheck, parse_flawfinder
from flame.github import repository_name, unpack, validate_scope
from flame.store import Conflict, Store
from flame.worker import Worker


XML = '''<?xml version="1.0"?><results version="2"><errors><error id="bufferAccessOutOfBounds" severity="error" msg="Overflow" cwe="788"><location file="/src/test.c" line="4"/></error></errors></results>'''
CSV = 'File,Line,Name,Warning,Level,Suggestion,Category\n/src/test.c,4,strcpy,Unsafe copy,4,Use bounds,buffer\n'


class FindingTests(unittest.TestCase):
    def test_parse_and_preserve_evidence(self):
        obs = parse_cppcheck(XML)[0]
        self.assertEqual((obs['path'], obs['line'], obs['category']), ('test.c', 4, 'CWE-788'))
        self.assertIn('bufferAccessOutOfBounds', obs['original'])
        self.assertEqual(parse_flawfinder(CSV)[0]['severity'], 'level 4')

    def test_valid_zero_findings_and_invalid_formats(self):
        self.assertEqual(parse_cppcheck('<results><errors/></results>'), [])
        self.assertEqual(parse_flawfinder(CSV.splitlines()[0] + '\n'), [])
        for parser in (parse_cppcheck, parse_flawfinder):
            with self.assertRaises(ValueError):
                parser('not scanner output')

    def test_consolidation_keeps_different_same_line_findings(self):
        first = parse_cppcheck(XML)[0]
        other = {**first, 'rule': 'another-rule'}
        results = consolidate([first, first, other, *parse_flawfinder(CSV)])
        self.assertEqual(len(results), 3)
        self.assertEqual(sorted(len(f['observations']) for f in results), [1, 1, 2])

    def test_csv_quoting_and_formula_neutralization(self):
        observation = {**parse_flawfinder(CSV)[0], 'path': '=formula.c', 'message': 'text,"quoted"\nnext line'}
        scan = {'repository': 'owner/repo', 'revision': 'main', 'state': 'partial', 'updatedAt': 'today', 'findings': consolidate([observation]), 'warnings': ['incomplete']}
        rows = list(csv.reader(io.StringIO(export_report(scan, 'csv'))))
        self.assertEqual(rows[2][4], "'=formula.c")
        self.assertEqual(rows[2][8], observation['message'])
        self.assertIn('incomplete', rows[1][8])


class ArchiveTests(unittest.TestCase):
    def test_repository_and_scope_validation(self):
        self.assertEqual(repository_name('https://github.com/owner/repo.git'), 'owner/repo')
        for value in ['https://evil.example/owner/repo', 'owner/repo/other', '../repo']:
            with self.assertRaises(ValueError): repository_name(value)
        for value in ['../secret', '/etc', 'folder/../../secret', 'a\\b']:
            with self.assertRaises(ValueError): validate_scope(value)

    def archive(self, directory, name, type=tarfile.REGTYPE):
        archive = Path(directory) / 'input.tar.gz'
        with tarfile.open(archive, 'w:gz') as tar:
            item = tarfile.TarInfo(name); item.type = type
            item.size = 0; item.linkname = '/etc/passwd'
            tar.addfile(item, io.BytesIO())
        return archive

    def test_rejects_traversal_and_links(self):
        for name, type in [('root/../../outside', tarfile.REGTYPE), ('root/file', tarfile.SYMTYPE), ('root/file', tarfile.LNKTYPE)]:
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(ValueError): unpack(self.archive(directory, name, type), Path(directory) / 'out')

    def test_safe_extract(self):
        with tempfile.TemporaryDirectory() as directory:
            unpack(self.archive(directory, 'root/src/test.c'), Path(directory) / 'out')
            self.assertTrue((Path(directory) / 'out/src/test.c').is_file())
            self.assertEqual((Path(directory) / 'out').stat().st_mode & 0o777, 0o755)
            self.assertEqual((Path(directory) / 'out/src').stat().st_mode & 0o777, 0o755)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app(self.temp.name, start_worker=False, access_token='test-token')
        self.client = TestClient(self.app).__enter__()
        self.headers = {'Authorization': 'Bearer test-token', 'Idempotency-Key': 'key'}

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def create(self, **kwargs):
        return self.client.post('/api/scans', headers=self.headers, json={'repository':'owner/repo', **kwargs})

    def test_auth_origin_and_validation(self):
        self.assertEqual(self.client.get('/api/scans').status_code, 401)
        self.assertEqual(self.client.get('/api/scans', headers={**self.headers, 'Origin':'https://other.example'}).status_code, 403)
        self.assertEqual(self.create(subdirectory='../secret').status_code, 422)
        self.assertEqual(self.create(mode='custom', toolIds=[]).status_code, 400)

    def test_proxy_public_origin_is_explicit_and_still_requires_authentication(self):
        origin = 'https://flame.example.com'
        with tempfile.TemporaryDirectory() as directory:
            with TestClient(create_app(directory, start_worker=False, access_token='test-token', public_origin=origin)) as client:
                headers = {**self.headers, 'Origin':origin, 'Host':'upstream.internal:3000'}
                response = client.post('/api/scans', headers=headers, json={'repository':'owner/repo'})
                self.assertEqual(response.status_code, 202)
                self.assertEqual(client.get('/api/scans',headers={'Origin':origin}).status_code, 401)
                for bad in ('https://flame.example.com.evil.test', 'http://flame.example.com', 'https://flame.example.com:444', 'null', 'https://user@flame.example.com', origin+'/path'):
                    self.assertEqual(client.get('/api/scans',headers={**headers,'Origin':bad,'X-Forwarded-Host':bad,'Forwarded':'host=flame.example.com;proto=https'}).status_code,403)
                self.assertEqual(client.get('/api/scans',headers={**self.headers,'Origin':'http://testserver'}).status_code,200)
        # Supplying proxy headers alone must not enable an external origin.
        self.assertEqual(self.client.get('/api/scans',headers={**self.headers,'Origin':origin,'X-Forwarded-Host':'flame.example.com'}).status_code,403)

    def test_invalid_public_origins_fail_configuration(self):
        for origin in ('*','https://*.example.com','https://example.com/app','https://user:password@example.com','https://example.com?x=1','https://example.com#fragment','https://example.com:bad','null'):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                create_app(self.temp.name, start_worker=False, public_origin=origin)

    def test_idempotency_cancellation_and_recovery(self):
        first = self.create().json()
        self.assertEqual(first['id'], self.create().json()['id'])
        self.assertEqual(self.create(revision='other').status_code, 409)
        self.assertEqual(self.client.post(f'/api/scans/{first["id"]}/cancel', headers=self.headers).json()['state'], 'cancelled')
        store = self.app.state.store
        second = store.create({'repository':'owner/repo'}, 'second')
        self.assertEqual(store.claim()['id'], second['id'])
        store.recover()
        self.assertEqual(store.get(second['id'])['state'], 'failed')
        self.assertTrue(store.events(second['id']))

    def test_review_conflicts_source_links_and_exports(self):
        scan = self.create().json(); scan_id = scan['id']; store = self.app.state.store
        values = consolidate(parse_cppcheck(XML))
        store.update(scan_id, lambda doc: doc.update(state='completed', commit='a'*40, findings=values))
        result = self.client.get(f'/api/scans/{scan_id}/findings', headers=self.headers).json()
        self.assertIn('/blob/'+'a'*40+'/test.c#L4', result['items'][0]['sourceUrl'])
        url = f'/api/scans/{scan_id}/findings/{values[0]["id"]}/review'
        review = {'status':'confirmed', 'note':'Checked', 'version':0}
        self.assertEqual(self.client.patch(url, headers=self.headers, json=review).status_code, 200)
        self.assertEqual(self.client.patch(url, headers=self.headers, json=review).status_code, 409)
        report = self.client.get(f'/api/scans/{scan_id}/report?format=csv', headers=self.headers)
        self.assertIn('confirmed', report.text)
        self.assertEqual(self.client.get(f'/api/scans/{scan_id}/raw/secret', headers=self.headers).status_code, 404)

    def test_history_and_findings_pagination(self):
        scan = self.create().json()
        values = consolidate([{**parse_cppcheck(XML)[0], 'line':n} for n in range(1, 61)])
        self.app.state.store.update(scan['id'], lambda doc: doc.update(state='completed', commit='a'*40, findings=values))
        result = self.client.get(f'/api/scans/{scan["id"]}/findings?offset=25&limit=25', headers=self.headers).json()
        self.assertEqual(len(result['items']), 25); self.assertEqual(result['total'], 60)
        history = self.client.get('/api/scans', headers=self.headers).json()['items'][0]
        self.assertEqual(history['findingCount'], 60); self.assertNotIn('findings', history)

    def test_final_history_is_latest_per_repository_and_active_jobs_are_separate(self):
        store = self.app.state.store
        def add(key,repository,state):
            doc = store.create({'repository':repository,'revision':'main'},key)
            return store.update(doc['id'],lambda saved: saved.update(state=state))
        old = add('old','owner/repo','completed')
        latest = add('latest','OWNER/Repo','partial')
        active = add('running','owner/repo','preparing')
        other = add('other','owner/other','failed')
        add('cancelled','owner/cancelled','cancelled')
        def listing(view):
            return self.client.get('/api/scans?view='+view,headers=self.headers).json()['items']
        self.assertEqual([doc['id'] for doc in listing('latest')],[other['id'],latest['id']])
        self.assertEqual([doc['id'] for doc in listing('active')],[active['id']])
        self.assertEqual(len(listing('all')),5)
        # Reopening/reviewing an older result must not promote it to latest.
        store.update(old['id'],lambda doc: doc.update(warnings=['Reviewed later']))
        self.assertEqual(listing('latest')[1]['id'],latest['id'])
        store.update(active['id'],lambda doc: doc.update(state='completed'))
        self.assertFalse(listing('active'))
        self.assertEqual(listing('latest')[1]['id'],active['id'])
        self.assertEqual(self.client.get('/api/scans/'+old['id'],headers=self.headers).status_code,200)

    def test_final_history_paginates_repositories_after_collapsing_runs(self):
        store = self.app.state.store
        for repo in ('one','two','three'):
            for run in range(3):
                doc = store.create({'repository':'owner/'+repo},repo+str(run))
                store.update(doc['id'],lambda saved:saved.update(state='completed'))
        first = self.client.get('/api/scans?view=latest&limit=2',headers=self.headers).json()['items']
        second = self.client.get('/api/scans?view=latest&limit=2&offset=2',headers=self.headers).json()['items']
        self.assertEqual([doc['repository'] for doc in first+second],['owner/three','owner/two','owner/one'])
        self.assertTrue(all('findings' not in doc and doc['findingCount']==0 for doc in first+second))


class WorkerTests(unittest.TestCase):
    def test_partial_keeps_successful_zero_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            scan = store.create({'repository':'owner/repo','revision':'main','subdirectory':'','toolIds':['cppcheck','flawfinder']}, 'test')
            scan = store.claim()
            def snapshot(repo, sha, source, cancelled):
                source.mkdir(parents=True); (source/'test.c').write_text('int main(void) { return 0; }')
            with patch('flame.worker.GitHub') as github, patch('flame.runner.image_id', return_value='sha256:test'), patch('flame.runner.versions', return_value='test versions'), patch('flame.runner.available_tools', return_value={'cppcheck','flawfinder'}), patch('flame.runner.cleanup'), patch('flame.runner.execute', side_effect=['<results><errors/></results>', ValueError('tool failed')]):
                github.return_value.resolve.return_value = {'repository':'owner/repo', 'commit':'a'*40}
                github.return_value.snapshot.side_effect = snapshot
                Worker(store).run(scan)
            result = store.get(scan['id'])
            self.assertEqual(result['state'], 'partial'); self.assertEqual(result['findings'], [])
            self.assertTrue(result['warnings']); self.assertFalse((store.directory/'work'/scan['id']).exists())

    def test_cancellation_prevents_success(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(directory)
            scan = store.create({'repository':'owner/repo','revision':'main','subdirectory':'','toolIds':['cppcheck']}, 'test')
            scan = store.claim()
            def snapshot(repo, sha, source, cancelled):
                source.mkdir(parents=True); (source/'test.c').write_text('int x;')
                store.update(scan['id'], lambda doc: doc.update(state='cancelling'))
            with patch('flame.worker.GitHub') as github, patch('flame.runner.image_id', return_value='image'), patch('flame.runner.versions', return_value='versions'), patch('flame.runner.available_tools', return_value={'cppcheck'}), patch('flame.runner.cleanup'), patch('flame.runner.execute') as execute:
                github.return_value.resolve.return_value = {'repository':'owner/repo', 'commit':'a'*40}
                github.return_value.snapshot.side_effect = snapshot
                Worker(store).run(scan)
                execute.assert_not_called()
            self.assertEqual(store.get(scan['id'])['state'], 'cancelled')


if __name__ == '__main__':
    unittest.main()
