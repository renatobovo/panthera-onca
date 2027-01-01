"""Pytest isolation guard: runs every test session against a fresh, disposable SQLite DB.

Proves fresh-boot seeding (including demo_showcase_seed.py) works end-to-end and
prevents automated tests from polluting backend/panthera_onca.db (live demo DB).
"""

import os
import tempfile
from pathlib import Path

SANDBOX_DIR = Path(tempfile.gettempdir()) / "panthera_pytest_sandbox"
SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
SANDBOX_DB = SANDBOX_DIR / "panthera_onca_test.db"

if SANDBOX_DB.exists():
    SANDBOX_DB.unlink()

os.environ["DATABASE_URL"] = f"sqlite:///{SANDBOX_DB}"
