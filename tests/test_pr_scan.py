from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from flame.ci import decision, run


SHA='a'*40

class PRTests(unittest.TestCase):
    def test_coverage_and_threshold_are_separate_and_missing_coverage_never_passes(self):
        scan=dict(state='completed',expectedCommit=SHA,commit=SHA,toolIds=['bandit'],toolRuns=[{'tool':'bandit','state':'completed'}],findings=[{}])
        self.assertEqual(decision(scan,-1)[0],0)
        self.assertEqual(decision(scan,0)[0],1)
        self.assertEqual(decision(dict(scan,state='partial'),999)[0],2)
        self.assertEqual(decision(dict(scan,toolRuns=[]),999)[0],2)
        self.assertEqual(decision(dict(scan,commit='b'*40),999)[0],2)

    def test_exact_sha_scan_generates_persistent_evidence_and_cleans_work(self):
        with tempfile.TemporaryDirectory() as output:
            def snapshot(repo,sha,source,cancelled):
                self.assertEqual(sha,SHA)
                source.mkdir(parents=True); (source/'app.py').write_text('print("hello")')
            with patch('flame.worker.GitHub') as github, patch('flame.runner.image_id',return_value='sha256:image'), patch('flame.runner.versions',return_value='Bandit 1.9'), patch('flame.runner.available_tools',return_value={'bandit'}), patch('flame.runner.cleanup'), patch('flame.runner.execute',return_value='{"results":[],"errors":[]}'):
                github.return_value.resolve.return_value={'repository':'owner/repo','commit':SHA}
                github.return_value.snapshot.side_effect=snapshot
                code,summary=run(dict(repository='owner/repo',revision=SHA,language='python',analysisTypes=['source']),output,0)
                self.assertEqual(code,0); self.assertEqual(summary['scannedCommit'],SHA)
                for file in ('summary.json','evidence.json','report.txt','report.csv'):
                    self.assertTrue((Path(output)/file).is_file())

    def test_changed_resolved_sha_fails_without_checkout(self):
        with tempfile.TemporaryDirectory() as output, patch('flame.worker.GitHub') as github, patch('flame.runner.cleanup'):
            github.return_value.resolve.return_value={'repository':'owner/repo','commit':'b'*40}
            code,summary=run(dict(repository='owner/repo',revision=SHA),output)
            self.assertEqual(code,2)
            github.return_value.snapshot.assert_not_called()

    def test_mutable_refs_are_rejected(self):
        with tempfile.TemporaryDirectory() as output:
            with self.assertRaises(ValueError):
                run(dict(repository='owner/repo',revision='main'),output)
