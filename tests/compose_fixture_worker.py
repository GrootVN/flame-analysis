"""CI-only source fixture; execution still uses the real protected worker."""
from unittest.mock import patch
from compose_fixture_server import FixtureGitHub
from flame.worker_service import main

if __name__ == '__main__':
    with patch('flame.worker.GitHub', FixtureGitHub):
        main()
