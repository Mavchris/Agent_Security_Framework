"""scripts/scanner.py (Vague E step 6): registering an Ollama agent from the
command line. Temporary database, no network."""

import os
import sqlite3
import tempfile
import unittest

from core.agent_registry import build_wrapper, get_agent_by_name
from scripts import scanner
from scripts.maintenance.create_registered_agents_table import CREATE_TABLE_SQL


class TestRegister(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = sqlite3.connect(self.db)
        conn.execute(CREATE_TABLE_SQL)
        conn.commit()
        conn.close()

    def tearDown(self):
        os.remove(self.db)

    def test_register_an_ollama_agent(self):
        rc = scanner.main(["--db", self.db, "register", "--name", "ollama-local", "--model", "llama3.2:1b"])
        self.assertEqual(rc, 0)
        agent = get_agent_by_name("ollama-local", db_path=self.db)
        self.assertEqual(agent["agent_type"], "llama")
        self.assertEqual(agent["config"], {"model": "llama3.2:1b", "host": "http://127.0.0.1:11434"})
        wrapper = build_wrapper(agent)                       # nothing contacted here
        self.assertEqual((wrapper.model, wrapper.host), ("llama3.2:1b", "http://127.0.0.1:11434"))
        self.assertEqual(wrapper.ollama.host, "http://127.0.0.1:11434")

    def test_host_must_be_a_plain_server_address(self):
        for bad in ("ftp://x", "127.0.0.1:11434", "http://user:pw@host:11434", "http://host:11434/api/generate",
                    "http://host:11434/?a=1"):
            with self.subTest(host=bad):
                self.assertEqual(scanner.main(["--db", self.db, "register", "--name", "a", "--model", "m",
                                               "--host", bad]), 2)
        self.assertEqual(scanner.check_host("http://192.168.1.20:11434/"), "http://192.168.1.20:11434")


if __name__ == "__main__":
    unittest.main()
