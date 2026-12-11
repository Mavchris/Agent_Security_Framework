"""
Where the application keeps its databases and run logs.

Defaults are the repository's own data/ and logs/ folders, relative to the
working directory as before. ASIF_DATA_DIR / ASIF_LOG_DIR move them - the
test suite points both at a temporary folder (tests/conftest.py) so that no
test reads or writes the real data/threats.db, data/auth.db,
data/monitoring.db or logs/. Read once, at import: set them before importing
the application.
"""

import os

DATA_DIR = os.environ.get("ASIF_DATA_DIR") or "data"
LOG_DIR = os.environ.get("ASIF_LOG_DIR") or "logs"


def data_path(name: str) -> str:
    return os.path.join(DATA_DIR, name) if DATA_DIR != "data" else f"data/{name}"


def log_path(name: str) -> str:
    return os.path.join(LOG_DIR, name) if LOG_DIR != "logs" else f"logs/{name}"


THREATS_DB = data_path("threats.db")
AUTH_DB = data_path("auth.db")
MONITORING_DB = data_path("monitoring.db")
