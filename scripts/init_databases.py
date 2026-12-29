"""
Create every table and index of a new installation, in one command:

    python scripts/init_databases.py

- data/threats.db: threats and collection_runs (pipeline.process.create_database),
  registered_agents, scan_results, agent_components (agent inventories) and
  affected_ranges (version ranges, empty until they are loaded);
- data/auth.db: api_keys;
- data/monitoring.db: monitoring_logs and monitoring_alerts (kept for Vague F;
  nothing writes there in v2).

The data folder is core.paths' (data/ by default, ASIF_DATA_DIR moves it).
Idempotent: on an existing installation it only creates what is missing and
never changes or deletes a row. No network. Takes the shared write lock.
Prints ASCII only, so it runs on a Windows console without PYTHONUTF8.

Exit codes: 0 done, 3 the write lock is taken.
"""

import importlib.util
import os
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.paths import AUTH_DB, MONITORING_DB, THREATS_DB  # noqa: E402

MAINTENANCE = os.path.join(ROOT, "scripts", "maintenance")


def _script(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(MAINTENANCE, f"{name}.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tables(path):
    conn = sqlite3.connect(path)
    try:
        return sorted(r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"))
    finally:
        conn.close()


def init(threats_db=THREATS_DB, auth_db=AUTH_DB, monitoring_db=MONITORING_DB):
    """Create what is missing; returns {database file: [tables]}."""
    for path in (threats_db, auth_db, monitoring_db):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    from pipeline.process import create_database
    create_database(threats_db)

    # The table scripts of scripts/maintenance, pointed at these files.
    for name, attrs in (("create_registered_agents_table", {"DB_PATH": threats_db}),
                        ("create_scan_results_table", {"DB_PATH": threats_db}),
                        ("create_monitoring_tables", {"DB_PATH": monitoring_db}),
                        ("add_api_key_attribution_columns", {"THREATS_DB": threats_db, "MONITORING_DB": monitoring_db})):
        mod = _script(name)
        for attr, value in attrs.items():
            setattr(mod, attr, value)
        mod.main()

    from core import affected_ranges, inventory
    conn = sqlite3.connect(threats_db)
    try:
        conn.executescript(inventory.SCHEMA)
        conn.executescript(affected_ranges.SCHEMA)
        conn.commit()
    finally:
        conn.close()

    idx = _script("add_query_indexes")
    idx.CREATE_INDEXES = {threats_db: idx.CREATE_INDEXES[idx.THREATS_DB]}
    idx.DROP_INDEXES = {threats_db: idx.DROP_INDEXES[idx.THREATS_DB], monitoring_db: idx.DROP_INDEXES[idx.MONITORING_DB]}
    idx.main()

    from core import auth
    auth._get_connection(auth_db).close()  # creates api_keys

    return {path: _tables(path) for path in (threats_db, auth_db, monitoring_db)}


def main():
    from core.write_lock import WriteLockBusy, write_lock, EXIT_LOCKED
    os.makedirs(os.path.dirname(os.path.abspath(THREATS_DB)), exist_ok=True)  # the lock file lives there
    try:
        with write_lock("init_databases", THREATS_DB):
            result = init()
    except WriteLockBusy as e:
        print(f"STOPPED: {e}", file=sys.stderr)
        return EXIT_LOCKED
    for path, tables in result.items():
        print(f"{path}: {', '.join(tables)}")
    print("Databases ready. Next: collect the catalogue (python pipeline/process.py); "
          "each collection stores the version ranges of the vulnerabilities it brings in (INSTALLATION.md).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
