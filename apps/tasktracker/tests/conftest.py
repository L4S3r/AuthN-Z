"""
TaskTracker Test Suite Configuration (apps/tasktracker/tests/conftest.py)
"""

import os
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

os.environ["DATABASE_URL"] = os.getenv(
    "TEST_DATABASE_URL",
    "postgresql+asyncpg://authnz_app:testpassword123@127.0.0.1:5432/authnz_test",
)
os.environ["ENVIRONMENT"] = "testing"
os.environ["REQUIRE_REDIS"] = "false"
