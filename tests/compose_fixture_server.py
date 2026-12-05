"""CI-only app entrypoint: exercise real Docker wiring without GitHub's shared-IP quota."""
import os
from pathlib import Path
import shutil
from unittest.mock import patch

import uvicorn

from flame.app import create_app


class FixtureGitHub:
    def resolve(self, repository, revision):
        if repository != 'GrootVN/flame-analysis':
            raise ValueError('CI fixture only supports its public example repository')
        return {'repository':repository,'commit':'a'*40}

    def snapshot(self, repository, commit, destination, cancelled):
        if cancelled(): raise InterruptedError('Scan cancelled')
        shutil.copytree(Path(__file__).parent/'fixtures'/'scanners', destination/'tests'/'fixtures'/'scanners')

    def close(self):
        pass


if __name__ == '__main__':
    # This module is mounted by compose.ci.yaml only, never copied into the app image.
    with patch('flame.worker.GitHub', FixtureGitHub):
        uvicorn.run(create_app(),host='0.0.0.0',port=int(os.getenv('PORT','3000')))
