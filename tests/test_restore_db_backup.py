"""restore_db_backup: dry run writes nothing; --apply saves the current
state first, restores the backup exactly and leaves the backup untouched."""

import importlib.util
import os
import sqlite3

from core.db_backup import backup_db, open_backup

_spec = importlib.util.spec_from_file_location(
    "restore_db_backup",
    os.path.join(os.path.dirname(__file__), "..", "scripts", "maintenance", "restore_db_backup.py"))
R = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(R)


def _db(path, rows):
    c = sqlite3.connect(path)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT)")
    c.execute("CREATE TABLE collection_runs (id INTEGER PRIMARY KEY, status TEXT)")
    c.executemany("INSERT INTO threats (threat_id) VALUES (?)", [(r,) for r in rows])
    c.execute("INSERT INTO collection_runs (status) VALUES ('success')")
    c.commit()
    return c


def test_dry_run_then_apply_then_second_pass_at_zero(tmp_path):
    db = str(tmp_path / "threats.db")
    live = _db(db, ["A", "B"])
    bak = backup_db(db, str(tmp_path / "before.bak"))
    live.executemany("INSERT INTO threats (threat_id) VALUES (?)", [("C",), ("D",)])
    live.execute("INSERT INTO collection_runs (status) VALUES ('running')")
    live.commit()  # left in the WAL, not checkpointed
    bak_bytes = open(bak, "rb").read()

    dry = R.restore(db, bak, apply=False, log_dir=str(tmp_path / "logs"))
    assert not dry["written"]
    assert {d["table"] for d in dry["differences_before"]} == {"threats", "collection_runs"}
    assert live.execute("SELECT count(*) FROM threats").fetchone()[0] == 4
    live.close()

    r = R.restore(db, bak, apply=True, log_dir=str(tmp_path / "logs"))
    assert r["written"] and r["integrity_check"] == "ok" and r["differences_after"] == []
    assert os.path.exists(r["log"])
    # the state before the restore is kept, WAL content included
    saved = open_backup(r["safety_backup"])
    assert saved.execute("SELECT count(*) FROM threats").fetchone()[0] == 4
    assert saved.execute("SELECT status FROM collection_runs WHERE id=2").fetchone()[0] == "running"
    saved.close()
    c = sqlite3.connect(db)
    assert [x[0] for x in c.execute("SELECT threat_id FROM threats ORDER BY id")] == ["A", "B"]
    assert c.execute("SELECT count(*) FROM collection_runs").fetchone()[0] == 1
    c.close()
    assert open(bak, "rb").read() == bak_bytes  # backup never modified

    again = R.restore(db, bak, apply=True, log_dir=str(tmp_path / "logs"))
    assert again["differences_before"] == [] and not again["written"]
