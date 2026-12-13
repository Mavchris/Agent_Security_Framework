"""
Test isolation: no test reads or writes the real data/ or logs/.

Before any application module is imported, ASIF_DATA_DIR and ASIF_LOG_DIR
(core/paths.py) are pointed at a temporary folder, and the databases are
built there exactly as CI builds them (pipeline schema, the maintenance
schema scripts, seed_ci_threats.py). The folder is removed at the end of
the session.
"""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SANDBOX = tempfile.mkdtemp(prefix="asif_tests_")
os.environ["ASIF_DATA_DIR"] = os.path.join(_SANDBOX, "data")
os.environ["ASIF_LOG_DIR"] = os.path.join(_SANDBOX, "logs")
# No live network call from the enrichment of new rows (core.enrichment).
os.environ["ASIF_OFFLINE"] = "1"
os.makedirs(os.environ["ASIF_DATA_DIR"])
os.makedirs(os.environ["ASIF_LOG_DIR"])

if "core.paths" in sys.modules:          # imported before this file: paths already fixed
    raise RuntimeError("core.paths was imported before tests/conftest.py set ASIF_DATA_DIR")

_SCHEMA_SCRIPTS = ("create_registered_agents_table", "create_scan_results_table", "create_monitoring_tables",
                   "add_api_key_attribution_columns", "add_query_indexes", "seed_ci_threats")


def _build_databases():
    from pipeline.process import create_database
    from core.paths import THREATS_DB
    create_database(THREATS_DB)
    # The schema scripts use relative data/ paths: run them from the sandbox.
    env = dict(os.environ, PYTHONUTF8="1")
    for name in _SCHEMA_SCRIPTS:
        subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "maintenance", f"{name}.py")],
                       cwd=_SANDBOX, env=env, check=True, capture_output=True)


_build_databases()


def pytest_sessionfinish(session, exitstatus):
    import logging
    logging.shutdown()                    # orchestrator's FileHandler holds a log file open
    shutil.rmtree(_SANDBOX, ignore_errors=True)
