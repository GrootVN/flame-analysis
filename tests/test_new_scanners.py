import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from flame.app import create_app
from flame.findings import parse_output
from flame.store import Store
from flame.worker import Worker

BANDIT = {"results": [{"test_id":"B602", "filename":"/src/app.py", "line_number":3,
    "issue_text":"subprocess with shell=True", "issue_severity":"HIGH", "issue_confidence":"HIGH", "issue_cwe":{"id":78}}], "errors":[]}
SHELLCHECK = {"results":[{"code":2086, "file":"/src/script.sh", "line":2, "level":"info", "message":"Double quote to prevent globbing and word splitting."}], "errors":[], "files":1}


class ParserTests(unittest.TestCase):
    def test_bandit_preserves_severity_confidence_cwe_and_evidence(self):
        result = parse_output('bandit', json.dumps(BANDIT))
        observation = result.observations[0]
        self.assertEqual((observation['path'], observation['rule'], observation['category']), ('app.py', 'B602', 'CWE-78'))
        self.assertEqual(observation['severity'], 'HIGH')
        self.assertEqual(observation['confidence'], 'HIGH')
        self.assertEqual(observation['original'], BANDIT['results'][0])

    def test_shellcheck_preserves_rule_and_location(self):
        observation = parse_output('shellcheck', json.dumps(SHELLCHECK)).observations[0]
        self.assertEqual((observation['path'], observation['line'], observation['rule']), ('script.sh', 2, 'SC2086'))

    def test_empty_and_invalid_outputs(self):
        for tool in ('bandit', 'shellcheck'):
            empty = {'results':[], 'errors':[], 'files':1}
            self.assertEqual(parse_output(tool, json.dumps(empty)).observations, [])
            for bad in ('not json', '{}', '[]', '{"results":[],"errors":"error"}'):
                with self.assertRaises(ValueError): parse_output(tool, bad)

    def test_reported_errors_remain_visible(self):
        report = {**BANDIT, 'errors':[{'filename':'/src/bad.py', 'reason':'syntax error'}]}
        parsed = parse_output('bandit', json.dumps(report))
        self.assertEqual(len(parsed.observations), 1)
        self.assertEqual(len(parsed.errors), 1)


class LanguageTests(unittest.TestCase):
    def test_default_language_selection_and_incompatible_custom_tools(self):
        with tempfile.TemporaryDirectory() as directory, TestClient(create_app(directory, start_worker=False, access_token='')) as client:
            for language, expected in [('cpp',['cppcheck','flawfinder']), ('python',['bandit']), ('shell',['shellcheck'])]:
                response = client.post('/api/scans', headers={'Idempotency-Key':language}, json={'repository':'owner/repo', 'language':language})
                self.assertEqual(response.status_code, 202)
                self.assertEqual(response.json()['toolIds'], expected)
            mismatch = client.post('/api/scans', headers={'Idempotency-Key':'bad'}, json={'repository':'owner/repo','language':'python','mode':'custom','toolIds':['cppcheck']})
            self.assertEqual(mismatch.status_code, 400)

    def test_old_image_capabilities_not_overstated(self):
        with tempfile.TemporaryDirectory() as directory, TestClient(create_app(directory, start_worker=False, access_token='')) as client:
            with patch('flame.runner.image_id', return_value='old-image'), patch('flame.runner.available_tools', return_value={'cppcheck','flawfinder'}):
                tools = {tool['id']:tool for tool in client.get('/api/tools').json()['tools']}
                self.assertTrue(tools['cppcheck']['available'])
                self.assertFalse(tools['bandit']['available'])
                self.assertFalse(tools['shellcheck']['available'])

    def test_python_partial_results_and_shell_execution(self):
        for language, tool, filename, report in [('python','bandit','app.py',{**BANDIT,'errors':[{'reason':'one file skipped'}]}), ('shell','shellcheck','script.sh',SHELLCHECK)]:
            with self.subTest(language=language), tempfile.TemporaryDirectory() as directory:
                store = Store(directory)
                scan = store.create({'repository':'owner/repo', 'revision':'main', 'subdirectory':'', 'language':language, 'toolIds':[tool]}, 'test')
                scan = store.claim()
                def snapshot(repo, sha, source, cancelled):
                    source.mkdir(parents=True); (source/filename).write_text('fixture')
                with patch('flame.worker.GitHub') as github, patch('flame.runner.image_id', return_value='image'), patch('flame.runner.versions', return_value='versions'), patch('flame.runner.available_tools', return_value={tool}), patch('flame.runner.cleanup'), patch('flame.runner.execute', return_value=json.dumps(report)):
                    github.return_value.resolve.return_value = {'repository':'owner/repo','commit':'a'*40}
                    github.return_value.snapshot.side_effect = snapshot
                    Worker(store).run(scan)
                result = store.get(scan['id'])
                self.assertEqual(result['eligibleFiles'], 1)
                self.assertEqual(result['findings'][0]['observations'][0]['tool'], tool)
                self.assertEqual(result['state'], 'partial' if report['errors'] else 'completed')
                if report['errors']:
                    self.assertTrue(result['toolRuns'][0]['coverageErrors'])


if __name__ == '__main__':
    unittest.main()
