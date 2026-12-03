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
        self.temp = tempfile.TemporaryDirectory()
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

    def test_bandit_ignores_repository_ini(self):
        self.write_source('app.py', 'import subprocess\nsubprocess.call("echo " + input(), shell=True)\n')
        self.write_source('.bandit', '[bandit]\nskips = B602,B404\n')
        self.assertTrue(any(o['rule'] == 'B602' for o in self.run_tool('bandit').observations))

    def test_shellcheck_ignores_repository_rc(self):
        self.write_source('script.sh', '#!/bin/sh\necho $1\n')
        self.write_source('.shellcheckrc', 'disable=SC2086\n')
        self.assertTrue(any(o['rule'] == 'SC2086' for o in self.run_tool('shellcheck').observations))


if __name__ == '__main__':
    unittest.main()
