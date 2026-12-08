from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from flame.advisories import AdvisoryCatalog, sha256
from flame.app import create_app
from flame.dependency_inputs import assessment, lock_inventory
from flame.findings import parse_output
from flame.inventory import inventory
from flame.store import Store
from flame.worker import Worker

FIXTURES=Path(__file__).parent/'fixtures'/'scanners'


def database(root,ident='a'*32,age=1,version=2):
    folder=Path(root)/'versions'/ident/'db';folder.mkdir(parents=True,exist_ok=True)
    updated=datetime.now(timezone.utc)-timedelta(hours=age)
    metadata={'Version':version,'UpdatedAt':updated.isoformat(),'NextUpdate':(updated+timedelta(hours=6)).isoformat()}
    (folder/'metadata.json').write_text(json.dumps(metadata));(folder/'trivy.db').write_bytes(b'unit fixture, not a real advisory DB')
    record={'id':ident,'updatedAt':metadata['UpdatedAt'],'nextUpdate':metadata['NextUpdate'],'sha256':sha256(folder/'trivy.db')}
    (Path(root)/'current.json').write_text(json.dumps(record))
    return record


class InventoryTests(unittest.TestCase):
    def test_framework_inventory_is_static_and_records_dependency_gaps(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); marker=root/'executed'
            (root/'app.py').write_text(f'from fastapi import FastAPI\nopen({str(marker)!r},"w").write("bad")\n')
            (root/'requirements.txt').write_text('fastapi==0.141.1\n')
            result=inventory(root)
            self.assertEqual(result['frameworks'],['FastAPI']);self.assertFalse(marker.exists())
            self.assertEqual(result['languages'][0]['name'],'Python')
            self.assertIn('unsupported',result['dependencyGaps'][0]['reason'])

    def test_resolved_inventory_rejects_missing_versions_edges_and_manifest_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);shutil.copytree(FIXTURES/'dependencies'/'vulnerable',root,dirs_exist_ok=True)
            lock=root/'package-lock.json';original=json.loads(lock.read_text())
            self.assertEqual(lock_inventory(lock)['packages'],1)
            for mutate in ('version','edge','manifest','schema'):
                data=json.loads(json.dumps(original))
                if mutate=='version':data['packages']['node_modules/lodash']['version']='^4.17.20'
                if mutate=='edge':data['packages']['node_modules/lodash']['dependencies']={'missing':'1.0.0'}
                if mutate=='manifest':data['packages']['']['dependencies']={}
                if mutate=='schema':data['lockfileVersion']=1
                lock.write_text(json.dumps(data))
                locks,errors=assessment(root)
                self.assertFalse(locks);self.assertTrue(errors)

    def test_unsupported_ecosystem_does_not_disappear_beside_a_supported_lock(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);shutil.copytree(FIXTURES/'dependencies'/'clean',root,dirs_exist_ok=True)
            (root/'poetry.lock').write_text('version = "1.0"')
            locks,errors=assessment(root)
            self.assertEqual(len(locks),1);self.assertEqual(len(errors),1)
            self.assertTrue(errors[0]['file'].endswith('poetry.lock'))


class AdvisoryTests(unittest.TestCase):
    def test_fresh_stale_missing_schema_future_and_checksum_gates(self):
        with tempfile.TemporaryDirectory() as d:
            catalog=AdvisoryCatalog(d)
            self.assertFalse(catalog.status()['ready'])
            database(d)
            with catalog.pin() as record:self.assertTrue(record['ready']);self.assertIn(record['id'],catalog.pins)
            self.assertFalse(catalog.pins)
            for age,version in ((72,2),(1,99),(-2,2)):
                database(d,age=age,version=version)
                with self.assertRaises(ValueError):
                    with catalog.pin():pass
            database(d);(Path(d)/'versions'/('a'*32)/'db'/'trivy.db').write_bytes(b'corrupted')
            with self.assertRaises(ValueError):
                with catalog.pin():pass

    def test_failed_refresh_preserves_previous_published_database(self):
        with tempfile.TemporaryDirectory() as d:
            catalog=AdvisoryCatalog(d);old=database(d)
            with patch('flame.runner.image_id',return_value='image'),patch('flame.runner.docker'),patch('flame.advisories.subprocess.run',return_value=subprocess.CompletedProcess([],1,'','registry unavailable')):
                catalog._refresh()
            self.assertEqual(catalog.current(verify=True)['id'],old['id'])
            self.assertTrue(catalog.status()['ready']);self.assertTrue(catalog.error)

    def test_refresh_is_db_only_and_publishes_complete_files_atomically(self):
        with tempfile.TemporaryDirectory() as d:
            catalog=AdvisoryCatalog(d)
            def download(command,**kwargs):
                self.assertNotIn('/src',str(command));self.assertNotIn('docker.sock',str(command))
                self.assertIn('--read-only',command);self.assertIn('--download-db-only',str(command))
                mounted=command[command.index('--mount')+1]
                self.assertIn('/versions/',mounted)
                stage=Path(mounted.split('src=',1)[1].split(',')[0])/'db';stage.mkdir()
                self.assertEqual(command[-3],'/advisories')
                self.assertIn('--cap-add=CHOWN',command)
                updated=datetime.now(timezone.utc)
                (stage/'metadata.json').write_text(json.dumps({'Version':2,'UpdatedAt':updated.isoformat(),'NextUpdate':(updated+timedelta(hours=6)).isoformat()}))
                (stage/'trivy.db').write_bytes(b'fixture')
                return subprocess.CompletedProcess(command,0,'','')
            with patch('flame.runner.image_id',return_value='image'),patch('flame.runner.docker'),patch('flame.advisories.subprocess.run',side_effect=download):catalog._refresh()
            self.assertIsNone(catalog.error)
            self.assertTrue(catalog.current(verify=True)['ready'])


class RepositoryCheckApiTests(unittest.TestCase):
    def test_worker_can_pin_a_configured_cache_outside_its_temporary_job_store(self):
        with tempfile.TemporaryDirectory() as d,tempfile.TemporaryDirectory() as cache:
            record=database(cache);store=Store(d)
            store.create({'repository':'owner/repo','revision':'main','subdirectory':'','language':None,'analysisTypes':['dependencies'],'toolIds':['trivy-vuln']},'dependency')
            scan=store.claim()
            with patch.dict('os.environ',{'FLAME_ADVISORY_DIR':cache}),patch('flame.worker.GitHub') as github,patch('flame.runner.image_id',return_value='image'),patch('flame.runner.versions',return_value='versions'),patch('flame.runner.available_tools',return_value={'trivy-vuln'}),patch('flame.runner.cleanup'),patch('flame.runner.execute',return_value=json.dumps({'results':[],'errors':[],'assessedFiles':1,'packages':1})) as execute:
                github.return_value.resolve.return_value={'repository':'owner/repo','commit':'a'*40}
                github.return_value.snapshot.side_effect=lambda repo,sha,destination,cancelled:shutil.copytree(FIXTURES/'dependencies'/'clean',destination)
                Worker(store).run(scan)
            doc=store.get(scan['id'])
            self.assertEqual(doc['state'],'completed')
            self.assertEqual(doc['toolRuns'][0]['advisory']['sha256'],record['sha256'])
            self.assertEqual(execute.call_args.kwargs['advisory']['path'],str(Path(cache)/'versions'/record['id']))

    def test_new_checks_and_input_groups_are_explicit_and_legacy_requests_still_work(self):
        with tempfile.TemporaryDirectory() as d,TestClient(create_app(d,start_worker=False,access_token='')) as client:
            def create(key,**kwargs):return client.post('/api/scans',headers={'Idempotency-Key':key},json={'repository':'owner/repo',**kwargs})
            self.assertEqual(create('legacy').status_code,202)
            doc=create('new',analysisTypes=['dependencies','semantic'],language='python').json()
            self.assertEqual(set(doc['toolIds']),{'trivy-vuln','semgrep'})
            self.assertEqual(create('wrong-language',analysisType='semantic',language='cpp').status_code,400)
            for kind in ('artifact','runtime'):self.assertEqual(create(kind,inputType=kind).status_code,422)
            with patch('flame.runner.image_id',return_value=None):tools=client.get('/api/tools').json()
            self.assertEqual([row['id'] for row in tools['inputTypes']],['repository','runtime','artifact'])
            self.assertFalse(tools['advisories']['ready'])
            self.assertFalse(client.get('/api/advisories').json()['ready'])

    def test_advisory_refresh_requires_workspace_auth_and_same_origin(self):
        with tempfile.TemporaryDirectory() as d,TestClient(create_app(d,start_worker=False,access_token='token')) as client:
            self.assertEqual(client.post('/api/advisories/refresh').status_code,401)
            self.assertEqual(client.post('/api/advisories/refresh',headers={'Authorization':'Bearer token','Origin':'https://other.example'}).status_code,403)

    def test_missing_database_fails_only_dependency_check(self):
        with tempfile.TemporaryDirectory() as d:
            store=Store(d)
            store.create({'repository':'owner/repo','revision':'main','subdirectory':'','language':None,'analysisTypes':['secrets','dependencies'],'toolIds':['gitleaks','trivy-vuln']},'combined')
            scan=store.claim()
            def snapshot(repo,sha,destination,cancelled):shutil.copytree(FIXTURES/'dependencies'/'clean',destination)
            with patch('flame.worker.GitHub') as github,patch('flame.runner.image_id',return_value='image'),patch('flame.runner.versions',return_value='versions'),patch('flame.runner.available_tools',return_value={'gitleaks','trivy-vuln'}),patch('flame.runner.cleanup'),patch('flame.runner.execute',return_value=json.dumps({'redacted':True,'results':[],'errors':[]})) as execute:
                github.return_value.resolve.return_value={'repository':'owner/repo','commit':'a'*40}
                github.return_value.snapshot.side_effect=snapshot
                Worker(store).run(scan)
            doc=store.get(scan['id'])
            self.assertEqual(doc['state'],'partial');self.assertEqual(execute.call_count,1)
            self.assertEqual(doc['toolRuns'][1]['state'],'failed');self.assertIn('inventory',doc)


class RepositoryParserTests(unittest.TestCase):
    def test_dependencies_keep_package_evidence_and_fail_zero_assessment(self):
        row={'VulnerabilityID':'CVE-example','PkgName':'lodash','InstalledVersion':'4.17.20','FixedVersion':'4.17.21','Severity':'HIGH'}
        parsed=parse_output('trivy-vuln',json.dumps({'results':[{'Target':'/src/package-lock.json','Vulnerabilities':[row]}],'errors':[],'assessedFiles':1,'packages':1}))
        self.assertEqual(parsed.observations[0]['original'],row);self.assertEqual(parsed.details['packages'],1)
        self.assertTrue(parse_output('trivy-vuln',json.dumps({'results':[],'errors':[],'assessedFiles':0})).errors)

    def test_semgrep_requires_reviewed_pack_and_preserves_native_severity(self):
        report={'rulePack':'flame-python-web-v1','results':[{'check_id':'flame.python.request-to-sql','path':'/src/app.py','start':{'line':5},'extra':{'severity':'ERROR','message':'Tainted SQL'}}],'errors':[],'assessedFiles':1}
        parsed=parse_output('semgrep',json.dumps(report))
        self.assertEqual(parsed.observations[0]['severity'],'ERROR');self.assertEqual(parsed.assessed_files,1)
        with self.assertRaises(ValueError):parse_output('semgrep',json.dumps({**report,'rulePack':'unknown'}))
