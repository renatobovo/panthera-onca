import os
import sys
import tempfile

# Ensure backend root is on python sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

# Isolate pytest against a dedicated temporary SQLite DB so dev DB is never mutated
_test_db_fd, _test_db_path = tempfile.mkstemp(prefix="panthera_test_", suffix=".db")
os.close(_test_db_fd)
os.environ["DATABASE_URL"] = f"sqlite:///{_test_db_path}"
os.environ["ENVIRONMENT"] = "development"
os.environ["ALLOW_DEMO_MODE"] = "true"


def pytest_sessionfinish(session, exitstatus):
    for suffix in ("", "-wal", "-shm"):
        path = _test_db_path + suffix
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass
