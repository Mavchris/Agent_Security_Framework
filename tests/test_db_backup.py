"""
Maintenance backups (core.db_backup): a backup must hold the writes that are
still in the WAL file. Until 2026-12-13 the scripts copied threats.db with
shutil.copy2 and missed them.
"""

import glob
import os
import re
import shutil
import sqlite3
import tempfile
import unittest

from core.db_backup import backup_db, open_backup

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestBackupIncludesWal(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "threats.db")
        # The writer stays open with automatic checkpoints off: its committed
        # rows stay in threats.db-wal, as on the real database between checkpoints.
        self.writer = sqlite3.connect(self.db)
        self.writer.execute("PRAGMA journal_mode = WAL")
        self.writer.execute("PRAGMA wal_autocheckpoint = 0")
        self.writer.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT)")
        self.writer.commit()
        self.writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.writer.execute("INSERT INTO threats (threat_id) VALUES ('IN-THE-WAL')")
        self.writer.commit()

    def tearDown(self):
        self.writer.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    @staticmethod
    def ids(path):
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            return [r[0] for r in conn.execute("SELECT threat_id FROM threats")]
        finally:
            conn.close()

    def test_the_wal_really_holds_the_row(self):
        self.assertGreater(os.path.getsize(self.db + "-wal"), 0)
        copy = os.path.join(self.dir, "file_copy.bak")
        shutil.copy2(self.db, copy)            # the old way: threats.db alone
        self.assertEqual(self.ids(copy), [])   # the committed row is missing

    def test_backup_holds_the_writes_still_in_the_wal(self):
        bak = backup_db(self.db, os.path.join(self.dir, "threats_before_x.bak"))
        self.assertEqual(self.ids(bak), ["IN-THE-WAL"])
        self.assertFalse(os.path.exists(bak + "-wal"))
        conn = sqlite3.connect(bak)
        self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "delete")
        conn.close()

    def test_never_overwrites_and_never_writes_the_source(self):
        bak = backup_db(self.db, os.path.join(self.dir, "b.bak"))
        again = backup_db(self.db, bak)                 # same second, same name
        self.assertEqual(os.path.basename(again), "b_2.bak")
        self.assertEqual(self.ids(bak), ["IN-THE-WAL"])  # the first one is untouched
        with self.assertRaises(FileNotFoundError):
            backup_db(os.path.join(self.dir, "missing.db"), os.path.join(self.dir, "c.bak"))
        self.assertEqual(self.ids(self.db), ["IN-THE-WAL"])

    def test_open_backup_leaves_no_side_file(self):
        # A WAL-mode file, as the backups made by shutil.copy2 before 2026-12-13.
        old = os.path.join(self.dir, "old_copy.bak")
        shutil.copy2(self.db, old)
        conn = open_backup(old)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0], 0)
        with self.assertRaises(sqlite3.OperationalError):
            conn.execute("DELETE FROM threats")
        conn.close()
        self.assertEqual(sorted(f for f in os.listdir(self.dir) if f.startswith("old_copy")), ["old_copy.bak"])

    def test_a_script_backup_holds_the_wal(self):
        """End to end: a maintenance script's --apply backup (classify)."""
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "classify_2026_12", os.path.join(ROOT, "scripts", "maintenance", "classify_2026_12.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.writer.execute("DROP TABLE threats")
        self.writer.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, threat_id TEXT UNIQUE, source TEXT, "
                            "title TEXT, description TEXT, is_synthetic INTEGER DEFAULT 0, ai_relevant INTEGER, "
                            "item_type TEXT, product TEXT, cwe_ids TEXT)")
        self.writer.execute("INSERT INTO threats (threat_id, source, title, description, ai_relevant, item_type) "
                            "VALUES ('NVD-CVE-2026-0001', 'NVD', 'SQL injection in langchain', "
                            "'SQL injection in the LLM agent', 1, 'vulnerability')")
        self.writer.commit()
        rep = mod.run(self.db, apply=True, log_dir=os.path.join(self.dir, "logs"))
        self.assertEqual(self.ids(rep["backup"]), ["NVD-CVE-2026-0001"])


class TestNoFileCopyBackupLeft(unittest.TestCase):

    def test_maintenance_scripts_back_up_through_the_sqlite_api(self):
        offenders = []
        for path in glob.glob(os.path.join(ROOT, "scripts", "maintenance", "*.py")):
            with open(path, encoding="utf-8") as f:
                if re.search(r"shutil\.copy(2|file)?\(", f.read()):
                    offenders.append(os.path.basename(path))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
