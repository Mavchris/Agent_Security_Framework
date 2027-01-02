"""The dry runs of create_agent_components_table_2026_12.py and
load_euvd_2026_12.py work on a full copy of the database in a temporary
folder: the folder is removed after the run, also when the run fails.
Temporary databases, no network."""

import os
import shutil
import tempfile
import unittest
from unittest.mock import patch

from pipeline.process import create_database
from tests.test_load_euvd import _load as load_euvd_module


class _Folders:
    """Records the temporary folders a script creates."""

    def __init__(self):
        self.made = []
        self._real = tempfile.mkdtemp

    def __call__(self, *a, **k):
        path = self._real(*a, **k)
        self.made.append(path)
        return path


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "threats.db")
        create_database(self.db)
        self.folders = _Folders()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def assert_removed(self, prefix):
        made = [p for p in self.folders.made if os.path.basename(p).startswith(prefix)]
        self.assertEqual(len(made), 1, self.folders.made)
        self.assertFalse(os.path.exists(made[0]), "dry-run copy left behind")


class TestAgentComponentsDryRun(Base):
    def setUp(self):
        super().setUp()
        from scripts.maintenance import create_agent_components_table_2026_12 as T
        self.T = T

    def test_removed_after_success(self):
        with patch.object(self.T.tempfile, "mkdtemp", self.folders):
            r = self.T.run(self.db, apply=False, log_dir=self.tmp)
        self.assertEqual(r["integrity_check"], "ok")
        self.assert_removed("asif_components_dry_")

    def test_removed_after_an_error(self):
        with patch.object(self.T.tempfile, "mkdtemp", self.folders), \
                patch.object(self.T, "create", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.T.run(self.db, apply=False, log_dir=self.tmp)
        self.assert_removed("asif_components_dry_")

    def test_apply_makes_no_temporary_folder(self):
        with patch.object(self.T.tempfile, "mkdtemp", self.folders):
            self.T.run(self.db, apply=True, log_dir=self.tmp)
        self.assertEqual([p for p in self.folders.made if "asif_components_dry_" in p], [])


class TestEuvdDryRun(Base):
    def setUp(self):
        super().setUp()
        self.mod = load_euvd_module()

    def run_it(self, **patches):
        cwd = os.getcwd()
        os.chdir(self.tmp)     # the pipeline writes its raw dump under data/ of the working folder
        try:
            with patch.object(self.mod.tempfile, "mkdtemp", self.folders):
                return self.mod.run(self.db, False, records=[], log_dir=self.tmp, enrich_get=lambda *a, **k: None)
        finally:
            os.chdir(cwd)

    def test_removed_after_success(self):
        r = self.run_it()
        self.assertEqual(r["integrity_check"], "ok")
        self.assert_removed("asif_euvd_dry_")

    def test_removed_after_an_error(self):
        with patch.object(self.mod, "store", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.run_it()
        self.assert_removed("asif_euvd_dry_")


if __name__ == "__main__":
    unittest.main()
