import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from flame.runner import source_mount


class DockerSetupTests(unittest.TestCase):
    def test_host_python_keeps_the_read_only_checkout_bind(self):
        with patch.dict(os.environ, {'FLAME_WORK_VOLUME':''}):
            self.assertEqual(source_mount('/temporary/checkout'), 'type=bind,src=/temporary/checkout,dst=/src,readonly')

    def test_container_mounts_only_its_checkout_subpath_not_database_or_other_jobs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'work'/'job-id'/'source'
            source.mkdir(parents=True)
            with patch.dict(os.environ, {'FLAME_WORK_VOLUME':'flame-analysis-data','FLAME_DATA_DIR':directory}):
                self.assertEqual(source_mount(source), 'type=volume,src=flame-analysis-data,dst=/src,volume-subpath=work/job-id/source,readonly')
                with self.assertRaises(ValueError): source_mount(root)
                with self.assertRaises(ValueError): source_mount(root.parent/'outside')
            with patch.dict(os.environ, {'FLAME_WORK_VOLUME':'bad,dst=/other','FLAME_DATA_DIR':directory}):
                with self.assertRaises(ValueError): source_mount(source)
