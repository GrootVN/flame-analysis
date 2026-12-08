"""Opt-in checks against real, restricted scanner containers."""
import os
from pathlib import Path
import tempfile
import unittest

from flame import runner
from flame.findings import parse_output


@unittest.skipUnless(os.getenv('FLAME_RUN_DOCKER_TESTS') == '1', 'Set FLAME_RUN_DOCKER_TESTS=1 after building the scanner image')
class ContainerTests(unittest.TestCase):
    def setUp(self):
        self.image = runner.image_id()
        self.assertIsNotNone(self.image)
        self.temp = tempfile.TemporaryDirectory(dir=os.getenv('FLAME_CONTAINER_TEST_DIR') or None)
        root = Path(self.temp.name); root.chmod(0o755)
        self.source = root / 'source'; self.source.mkdir(); self.source.chmod(0o755)
        self.artifacts = root / 'artifacts'; self.artifacts.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def run_tool(self, tool):
        raw = runner.execute('acceptance', tool, self.source, '', self.artifacts, lambda: False, resolved_image=self.image)
        return parse_output(tool, raw)

    def write_source(self, name, content):
        path = self.source / name; path.write_text(content); path.chmod(0o644)

    def test_image_has_all_tools_and_versions(self):
        self.assertEqual(set(runner.available_tools(self.image)), set(runner.TOOLS))
        versions = runner.versions(self.image)
        self.assertIn('1.9.4', versions)
        self.assertIn('ShellCheck', versions)

    def test_bandit_findings_clean_output_and_processing_errors(self):
        self.write_source('app.py', 'import subprocess\nsubprocess.call("echo " + input(), shell=True)\n')
        result = self.run_tool('bandit')
        self.assertTrue(any(o['rule'] == 'B602' for o in result.observations))
        self.assertFalse(result.errors)
        self.write_source('app.py', 'def square(value):\n    return value * value\n')
        clean = self.run_tool('bandit')
        self.assertFalse(clean.observations); self.assertFalse(clean.errors)
        self.write_source('bad.py', 'def broken(:\n')
        self.assertTrue(self.run_tool('bandit').errors)

    def test_shellcheck_findings_exit_one_and_clean_output(self):
        self.write_source('script.sh', '#!/bin/sh\necho $1\n')
        result = self.run_tool('shellcheck')
        self.assertTrue(any(o['rule'] == 'SC2086' for o in result.observations))
        self.assertFalse(result.errors)
        self.write_source('script.sh', '#!/bin/sh\nprintf "%s\\n" "$1"\n')
        clean = self.run_tool('shellcheck')
        self.assertFalse(clean.observations); self.assertFalse(clean.errors)

    def test_bandit_large_input_keeps_json_output_without_progress_banner(self):
        for index in range(60):
            self.write_source(f'clean_{index}.py','def square(value):\n    return value * value\n')
        parsed=self.run_tool('bandit')
        self.assertFalse(parsed.errors)
        self.assertFalse(parsed.observations)

    def test_bandit_ignores_repository_ini(self):
        self.write_source('app.py', 'import subprocess\nsubprocess.call("echo " + input(), shell=True)\n')
        self.write_source('.bandit', '[bandit]\nskips = B602,B404\n')
        self.assertTrue(any(o['rule'] == 'B602' for o in self.run_tool('bandit').observations))

    def test_shellcheck_ignores_repository_rc(self):
        self.write_source('script.sh', '#!/bin/sh\necho $1\n')
        self.write_source('.shellcheckrc', 'disable=SC2086\n')
        self.assertTrue(any(o['rule'] == 'SC2086' for o in self.run_tool('shellcheck').observations))

    def test_gitleaks_redacts_values_and_ignores_repository_config(self):
        secret = 'ghp_' + 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5'
        self.write_source('config.env', 'GITHUB_TOKEN=' + secret + '\n')
        self.write_source('.gitleaks.toml', '[allowlist]\npaths = [".*"]\n')
        parsed = self.run_tool('gitleaks')
        self.assertTrue(parsed.observations)
        self.assertFalse(parsed.errors)
        self.assertNotIn(secret, __import__('json').dumps(parsed.observations))
        for stream in ('stdout','stderr'):
            self.assertNotIn(secret, (self.artifacts / ('gitleaks.' + stream)).read_text())
        self.write_source('config.env', 'APP_NAME=example\n')
        clean = self.run_tool('gitleaks')
        self.assertFalse(clean.observations); self.assertFalse(clean.errors)

    def test_trivy_offline_checks_and_no_applicable_inputs(self):
        self.write_source('Dockerfile', 'FROM alpine:latest\nUSER root\n')
        # A repository must not be able to suppress findings through CLI configuration.
        self.write_source('trivy.yaml', 'severity: [UNKNOWN]\n')
        parsed = self.run_tool('trivy')
        self.assertTrue(parsed.observations)
        self.assertFalse(parsed.errors)
        self.assertEqual(parsed.assessed_files, 1)
        (self.source/'Dockerfile').unlink()
        (self.source/'trivy.yaml').unlink()
        self.write_source('notes.yaml', 'ordinary: configuration\n')
        empty = self.run_tool('trivy')
        self.assertEqual(empty.assessed_files, 0)
        self.assertTrue(empty.errors)
        self.write_source('pod.yaml', 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: unsafe-fixture\nspec:\n  containers:\n    - name: app\n      image: nginx:latest\n      securityContext:\n        privileged: true\n')
        kubernetes = self.run_tool('trivy')
        self.assertEqual(kubernetes.assessed_files, 1)
        self.assertFalse(kubernetes.errors)
        self.assertTrue(any(o['path'] == 'pod.yaml' and o['category'] == 'kubernetes' for o in kubernetes.observations))

    def test_config_scope_paths_and_silently_skipped_malformed_manifests(self):
        nested = self.source / 'deploy'; nested.mkdir(); nested.chmod(0o755)
        for name,content in [('Dockerfile','FROM alpine:latest\nUSER root\n'), ('bad.yaml','apiVersion: v1\nkind: Pod\nmetadata: [\n')]:
            path = nested/name; path.write_text(content); path.chmod(0o644)
        raw = runner.execute('acceptance','trivy',self.source,'deploy',self.artifacts,lambda:False,resolved_image=self.image)
        parsed = parse_output('trivy',raw)
        self.assertTrue(parsed.observations)
        self.assertEqual(parsed.observations[0]['path'],'deploy/Dockerfile')
        self.assertTrue(parsed.errors)
        self.assertTrue(any('bad.yaml' in error.get('file','') for error in parsed.errors))

    def test_reviewed_semgrep_pack_finds_tainted_flows_but_not_parameterized_or_fixed_inputs(self):
        fixtures=Path(__file__).parent/'fixtures'/'scanners'/'python-web'
        for path in fixtures.glob('*.py'):self.write_source(path.name,path.read_text())
        self.write_source('.semgrepignore','*.py\n')
        parsed=self.run_tool('semgrep')
        self.assertEqual({row['rule'] for row in parsed.observations},{'flame.python.request-to-sql','flame.python.request-to-file'})
        self.assertTrue(all(row['path']=='vulnerable.py' for row in parsed.observations))
        self.assertEqual(parsed.assessed_files,2);self.assertFalse(parsed.errors)

    def test_semgrep_syntax_error_is_incomplete_not_clean(self):
        self.write_source('bad.py','def broken(:\n')
        parsed=self.run_tool('semgrep')
        self.assertTrue(parsed.errors)


if __name__ == '__main__':
    unittest.main()
