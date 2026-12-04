import json
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from flame.app import create_app
from flame.findings import export_report, parse_output
from flame.store import Store
from flame.worker import Worker

SECRET_REPORT = {'redacted':True, 'errors':[], 'results':[{'RuleID':'generic-api-key', 'File':'/src/config.env', 'StartLine':2, 'Secret':'sensitive-value', 'Match':'sensitive-value', 'Line':'sensitive-value'}]}
TRIVY_REPORT = {'SchemaVersion':2, 'Results':[{'Target':'Dockerfile', 'Class':'config', 'Type':'dockerfile',
    'MisconfSummary':{'Successes':1, 'Failures':1}, 'Misconfigurations':[
        {'ID':'DS-0002', 'Title':'Root user', 'Message':'Avoid running as root', 'Severity':'HIGH', 'Status':'FAIL', 'CauseMetadata':{'StartLine':2}},
        {'ID':'DS-0003', 'Status':'PASS'},
    ]}]}


class WorkflowParserTests(unittest.TestCase):
    def test_secret_evidence_has_no_values_or_unknown_fields(self):
        parsed = parse_output('gitleaks', json.dumps(SECRET_REPORT))
        self.assertEqual(parsed.observations[0]['path'], 'config.env')
        self.assertEqual(parsed.observations[0]['severity'], 'unverified')
        self.assertNotIn('sensitive-value', json.dumps(parsed.observations))
        self.assertEqual(parsed.observations[0]['original']['Secret'], 'REDACTED')
        with self.assertRaises(ValueError):
            parse_output('gitleaks', json.dumps({**SECRET_REPORT, 'redacted':False}))

    def test_config_findings_exclude_passes_and_record_assessed_files(self):
        parsed = parse_output('trivy', json.dumps(TRIVY_REPORT))
        self.assertEqual(len(parsed.observations), 1)
        self.assertEqual(parsed.observations[0]['line'], 2)
        self.assertEqual(parsed.assessed_files, 1)
        self.assertFalse(parsed.errors)

    def test_no_recognized_config_is_not_a_clean_assessment(self):
        for report in ({'SchemaVersion':2}, {'SchemaVersion':2,'Results':None}, {'SchemaVersion':2,'Results':[]}):
            parsed = parse_output('trivy', json.dumps(report))
            self.assertEqual(parsed.assessed_files, 0)
            self.assertTrue(parsed.errors)
        with self.assertRaises(ValueError):
            parse_output('trivy', '{"SchemaVersion":2,"Results":{}}')

    def test_successful_config_checks_without_findings_are_valid(self):
        report = {'SchemaVersion':2,'Results':[{'Target':'Dockerfile','Class':'config','MisconfSummary':{'Successes':4}}]}
        parsed = parse_output('trivy', json.dumps(report))
        self.assertEqual(parsed.assessed_files, 1)
        self.assertFalse(parsed.observations)
        self.assertFalse(parsed.errors)

    def test_config_processing_diagnostics_survive_normalization(self):
        parsed = parse_output('trivy', json.dumps({'report':TRIVY_REPORT, 'errors':[{'reason':'one file failed'}]}))
        self.assertEqual(len(parsed.observations), 1)
        self.assertTrue(parsed.errors)


class WorkflowApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app(self.temp.name, start_worker=False, access_token='')
        self.client = TestClient(self.app).__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def create(self, key, **config):
        return self.client.post('/api/scans', headers={'Idempotency-Key':key}, json={'repository':'owner/repo',**config})

    def test_workflow_defaults_are_distinct_and_source_is_backward_compatible(self):
        expected = [('source',['cppcheck','flawfinder']),('secrets',['gitleaks']),('iac',['trivy'])]
        for kind, tools in expected:
            response = self.create(kind, analysisType=kind)
            self.assertEqual(response.status_code, 202)
            doc = response.json()
            self.assertEqual(doc['toolIds'], tools)
            self.assertTrue(doc['coverage']['limitations'])
            if kind != 'source': self.assertIsNone(doc['language'])
        self.assertEqual(self.create('legacy').json()['analysisType'], 'source')

    def test_hidden_language_does_not_change_snapshot_workflow_identity(self):
        first = self.create('same', analysisType='secrets', language='cpp').json()
        second = self.create('same', analysisType='secrets', language='python').json()
        self.assertEqual(first['id'], second['id'])
        replay = self.create('same', analysisType='secrets', language=None).json()
        self.assertEqual(first['id'], replay['id'])
        self.assertEqual(self.create('missing-language', language=None).status_code, 400)

    def test_incompatible_and_unready_workflows_cannot_be_queued(self):
        for kind, tool in [('secrets','bandit'),('iac','gitleaks'),('source','trivy')]:
            self.assertEqual(self.create(kind, analysisType=kind,mode='custom',toolIds=[tool]).status_code, 400)
        for kind in ('dependencies','runtime','fuzzing','release','semantic'):
            self.assertEqual(self.create(kind, analysisType=kind).status_code, 422)

    def test_unready_use_cases_expose_missing_prerequisites(self):
        with patch('flame.runner.image_id',return_value=None):
            data = self.client.get('/api/tools').json()
        workflows = {row['id']:row for row in data['workflows']}
        self.assertTrue(workflows['secrets']['available'])
        self.assertFalse(workflows['dependencies']['available'])
        self.assertIn('freshness', workflows['dependencies']['description'])
        self.assertIn('harness', workflows['fuzzing']['description'])

    def test_report_retains_scope_and_follow_up(self):
        doc = self.create('report',analysisType='secrets').json()
        text = export_report(doc, 'text')
        csv = export_report(doc, 'csv')
        self.assertIn('no Git history', text)
        self.assertIn('rotate', text)
        self.assertIn('limitations', csv)
        self.assertIn('snapshot', csv)


class WorkflowExecutionTests(unittest.TestCase):
    def test_repository_workflows_use_non_source_files_and_fail_on_unassessed_configs(self):
        for kind, tool, filename, report, state in [
            ('secrets','gitleaks','config.env',SECRET_REPORT,'completed'),
            ('iac','trivy','manifest.yaml',{'SchemaVersion':2,'Results':[]},'failed'),
            ('iac','trivy','Dockerfile',{'report':TRIVY_REPORT,'errors':[{'reason':'other file failed'}]},'partial'),
        ]:
            with self.subTest(workflow=kind,state=state), tempfile.TemporaryDirectory() as directory:
                store = Store(directory)
                scan = store.create({'repository':'owner/repo','revision':'main','subdirectory':'','language':None,'analysisType':kind,'toolIds':[tool]}, 'test')
                scan = store.claim()
                def snapshot(repo,sha,source,cancelled):
                    source.mkdir(parents=True); (source/filename).write_text('apiVersion: v1\nkind: Pod\n' if filename.endswith('.yaml') else 'fixture')
                with patch('flame.worker.GitHub') as github, patch('flame.runner.image_id',return_value='image'), patch('flame.runner.versions',return_value='versions'), patch('flame.runner.available_tools',return_value={tool}), patch('flame.runner.cleanup'), patch('flame.runner.execute',return_value=json.dumps(report)):
                    github.return_value.resolve.return_value = {'repository':'owner/repo','commit':'a'*40}
                    github.return_value.snapshot.side_effect = snapshot
                    Worker(store).run(scan)
                doc = store.get(scan['id'])
                self.assertEqual(doc['state'], state)
                self.assertTrue(doc['coverage']['nextSteps'])
                self.assertNotIn('sensitive-value', json.dumps(doc))
                if state == 'failed': self.assertEqual(doc['toolRuns'][0]['assessedFiles'], 0)


if __name__ == '__main__':
    unittest.main()
