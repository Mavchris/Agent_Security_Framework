"""Shared database write lock (core.write_lock): taken by the pipeline, the
orchestrator and the maintenance scripts; a held lock stops the other
writer cleanly with who/since; a stale lock is reported, never removed
silently."""

import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from core import write_lock as W

ROOT = Path(__file__).resolve().parent.parent


def dead_pid():
    p = subprocess.Popen([sys.executable, "-c", "pass"])
    p.wait()
    return p.pid


class LockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        self.lock = W.lock_path(self.db)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def plant(self, pid, host=None, holder="someone else", since="2026-12-13T09:00:00"):
        with open(self.lock, "w", encoding="utf-8") as f:
            json.dump({"pid": pid, "host": host or socket.gethostname(), "holder": holder, "since": since}, f)


class TestWriteLock(LockTest):
    def test_lock_file_next_to_the_database_and_released(self):
        self.assertEqual(os.path.dirname(self.lock), self.tmp)
        with W.write_lock("test", self.db):
            info = json.load(open(self.lock, encoding="utf-8"))
            self.assertEqual((info["pid"], info["holder"]), (os.getpid(), "test"))
        self.assertFalse(os.path.exists(self.lock))

    def test_reentrant_in_one_process(self):
        with W.write_lock("orchestrator", self.db):
            with W.write_lock("pipeline", self.db):
                self.assertTrue(os.path.exists(self.lock))
            self.assertTrue(os.path.exists(self.lock))   # outer holder still holds it
        self.assertFalse(os.path.exists(self.lock))

    def test_held_by_a_live_process_says_who_and_since(self):
        self.plant(os.getppid(), holder="pipeline")
        with self.assertRaises(W.WriteLockBusy) as cm:
            with W.write_lock("classify", self.db):
                self.fail("must not run")
        msg = str(cm.exception)
        self.assertIn("'pipeline'", msg)
        self.assertIn("since 2026-12-13T09:00:00", msg)
        self.assertIn("nothing was written", msg)
        self.assertNotIsInstance(cm.exception, W.StaleWriteLock)
        self.assertTrue(os.path.exists(self.lock))

    def test_other_host_is_treated_as_held(self):
        self.plant(dead_pid(), host="another-host")
        with self.assertRaises(W.WriteLockBusy) as cm:
            with W.write_lock("x", self.db):
                pass
        self.assertNotIsInstance(cm.exception, W.StaleWriteLock)

    def test_stale_lock_is_reported_and_never_removed_silently(self):
        self.plant(dead_pid())
        with self.assertRaises(W.StaleWriteLock) as cm:
            with W.write_lock("x", self.db):
                pass
        self.assertIn("STALE", str(cm.exception))
        self.assertIn("--clear-stale", str(cm.exception))
        self.assertTrue(os.path.exists(self.lock))          # left in place

    def test_unreadable_lock_is_busy(self):
        with open(self.lock, "w") as f:
            f.write("not json")
        with self.assertRaises(W.WriteLockBusy):
            with W.write_lock("x", self.db):
                pass

    def test_clear_stale_only_removes_a_dead_process_lock(self):
        self.plant(os.getpid())
        self.assertFalse(W.clear_stale(self.db).get("removed"))
        self.assertTrue(os.path.exists(self.lock))
        self.plant(dead_pid())
        self.assertTrue(W.clear_stale(self.db)["removed"])
        self.assertFalse(os.path.exists(self.lock))

    def test_lock_of_another_holder_is_not_deleted_on_release(self):
        with W.write_lock("me", self.db):
            self.plant(12345, holder="intruder")   # replaced under our feet
        self.assertTrue(os.path.exists(self.lock))


class TestEntryPoints(LockTest):
    def test_locked_main_stops_cleanly(self):
        self.plant(os.getppid(), holder="pipeline")
        ran = []
        err = io.StringIO()
        with redirect_stderr(err):
            rc = W.locked_main(lambda: ran.append(1), "flag_rows", argv=["--apply", "--db", self.db])
        self.assertEqual((rc, ran), (W.EXIT_LOCKED, []))
        self.assertIn("STOPPED", err.getvalue())
        self.assertIn("'pipeline'", err.getvalue())

    def test_dry_run_needs_no_lock(self):
        self.plant(os.getppid(), holder="pipeline")
        self.assertEqual(W.locked_main(lambda: 0, "flag_rows", only_with="--apply", argv=["--db", self.db]), 0)

    def test_script_exits_3_without_writing(self):
        self.plant(os.getppid(), holder="pipeline")
        out = subprocess.run([sys.executable, str(ROOT / "scripts" / "maintenance" / "flag_rows_2026_12.py"),
                              "--db", self.db, "--flag", "role_review", "--ids", "X", "--apply"],
                             capture_output=True, text=True, cwd=ROOT, env=dict(os.environ, PYTHONUTF8="1"))
        self.assertEqual(out.returncode, W.EXIT_LOCKED)
        self.assertIn("STOPPED", out.stderr)
        self.assertFalse(os.path.exists(self.db))

    def test_cli_status_and_clear_stale(self):
        from importlib import util
        spec = util.spec_from_file_location("wl", ROOT / "scripts" / "maintenance" / "write_lock.py")
        mod = util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.plant(dead_pid())
        buf = io.StringIO()
        with redirect_stdout(buf):
            mod.main(["--db", self.db])
            self.assertEqual(mod.main(["--db", self.db, "--clear-stale"]), 0)
        self.assertIn("stale", buf.getvalue())
        self.assertIn("Removed stale lock", buf.getvalue())

    def test_every_writing_maintenance_script_takes_the_lock(self):
        writers = ["add_query_indexes", "create_monitoring_tables", "backfill_translations", "seed_ci_threats",
                   "reclassify_taxonomy_2026_08", "enable_wal_mode", "create_scan_results_table",
                   "create_registered_agents_table", "add_api_key_attribution_columns", "final_reclassify",
                   "reload_cwe_2026_12", "recompute_ai_relevance_2026_12", "migrate_data_quality_2026_12",
                   "mark_github_unavailable_2026_12", "flag_rows_2026_12", "classify_2026_12",
                   "backfill_item_type_2026_12", "severity_not_applicable_2026_12", "reload_product_2026_12",
                   "refresh_truncated_descriptions_2026_12", "refresh_arxiv_abstracts_2026_12",
                   "backfill_publication_dates_2026_12", "backfill_github_dates_2026_12",
                   "classify_asi_2026_12", "reload_euvd_aliases_2026_12"]
        for name in writers:
            text = (ROOT / "scripts" / "maintenance" / f"{name}.py").read_text(encoding="utf-8")
            self.assertIn("locked_main(main", text, name)

    def test_pipeline_refuses_before_collecting(self):
        from pipeline import process
        self.plant(os.getppid(), holder="classify_2026_12")
        with patch.object(process, "_run_pipeline") as inner:
            with self.assertRaises(W.WriteLockBusy):
                process.run_pipeline(db_path=self.db)
        inner.assert_not_called()

    def test_orchestrator_deduplicate_refuses(self):
        from orchestrator import PipelineOrchestrator
        self.plant(os.getppid(), holder="pipeline")
        orch = PipelineOrchestrator.__new__(PipelineOrchestrator)
        orch.db_path = self.db
        self.assertFalse(orch.deduplicate_threats())
        self.assertFalse(os.path.exists(self.db))


if __name__ == "__main__":
    unittest.main()
