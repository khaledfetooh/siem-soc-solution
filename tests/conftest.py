"""Shared test setup: isolated database and known settings, so tests never touch real data."""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

_tmp = tempfile.mkdtemp(prefix="sentinel-test-")
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_tmp, "test.db").replace("\\", "/")
os.environ["ADMIN_PASSWORD"] = "Test-Pass-12345"
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest-only"
os.environ.pop("AGENT_TOKEN", None)
os.environ.pop("ENABLE_REMOTE_SHELL", None)
os.environ["BLOCK_ENFORCE"] = "0"
