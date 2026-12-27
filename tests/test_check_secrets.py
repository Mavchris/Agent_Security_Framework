"""scripts/check_secrets.py: .env.example is allowed by name and its content is
always checked; every other .env file stays refused. The made-up keys below are
assembled at run time, so this file holds no key-looking text itself."""

import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import check_secrets as cs  # noqa: E402

HEX = "0123456789abcdef"
FAKE_UUID = "-".join([HEX[:8], HEX[8:12], HEX[12:16], HEX[:4], HEX[4:16]])
FAKE_GITHUB = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
FAKE_ANTHROPIC = "sk" + "-ant-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
FAKE_HF = "hf" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
CLEAN_TEMPLATE = b"NVD_API_KEY=your_nvd_key_here\nCENSYS_API_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx\n"


class TestPaths(unittest.TestCase):
    def test_env_example_at_the_root_is_allowed_by_name(self):
        self.assertEqual(cs.path_problems(".env.example"), [])

    def test_every_other_env_file_is_refused(self):
        for name in (".env", ".env.local", "config/.env.local", "config/.env.example", "docs/.env.example",
                     ".env.example.bak", "prod.env", ".envrc"):
            with self.subTest(name=name):
                self.assertTrue(any(".env file staged" in p for p in cs.path_problems(name)))

    def test_forbidden_folders_config_list_and_briefs(self):
        self.assertTrue(cs.path_problems("data/threats.db"))
        self.assertTrue(cs.path_problems("logs/run.log"))
        self.assertTrue(cs.path_problems("local_exports/report.html"))
        self.assertTrue(cs.path_problems("config/new_table.json"))
        self.assertEqual(cs.path_problems("config/component_identity.json"), [])
        self.assertTrue(cs.path_problems("VAGUE_E_SCANNER_COMPOSANTS_CLAUDE_CODE.md"))


class TestEnvExampleContent(unittest.TestCase):
    def test_clean_template_passes(self):
        self.assertEqual(cs.check([".env.example"], lambda n: CLEAN_TEMPLATE, []), [])

    def test_uuid_token_and_key_formats_are_caught_in_env_example(self):
        for label, value in (("UUID", FAKE_UUID), ("GitHub token", FAKE_GITHUB),
                             ("OpenAI / Anthropic key", FAKE_ANTHROPIC), ("Hugging Face token", FAKE_HF)):
            with self.subTest(label=label):
                blob = CLEAN_TEMPLATE + f"SOME_KEY={value}\n".encode()
                problems = cs.check([".env.example"], lambda n: blob, [])
                self.assertEqual([p for p in problems if p.startswith(label + ":")],
                                 [f"{label}: 1 hit(s) in .env.example"])

    def test_a_real_secret_value_is_caught_and_never_printed(self):
        real = "a-real-local-value-42"
        problems = cs.check([".env.example"], lambda n: CLEAN_TEMPLATE + real.encode(), [real])
        self.assertEqual(problems, ["real secret value #0 found in .env.example"])
        self.assertFalse(any(real in p for p in problems))

    def test_fake_key_files_skip_formats_only(self):
        name = sorted(cs.FAKE_KEY_FILES)[0]
        blob = FAKE_GITHUB.encode() + b" real-value-123"
        self.assertEqual(cs.check([name], lambda n: blob, []), [])
        self.assertEqual(cs.check([name], lambda n: blob, ["real-value-123"]),
                         [f"real secret value #0 found in {name}"])
        self.assertNotIn(".env.example", cs.FAKE_KEY_FILES)

    def test_this_script_does_not_match_itself(self):
        with open(cs.__file__, "rb") as f:
            self.assertEqual(cs.content_problems("scripts/check_secrets.py", f.read(), []), [])


class TestSecretValues(unittest.TestCase):
    def test_env_files_and_secret_named_variables(self):
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            os.makedirs(os.path.join(repo, "config"))
            with open(os.path.join(repo, "config", ".env.local"), "w", encoding="utf-8") as f:
                f.write("# comment=ignored-value\nNVD_API_KEY='file-value-123'\nSHORT=abc\n")
            values = cs.secret_values(repo, {"GITHUB_TOKEN": "env-token-456", "PATH": "/usr/bin:/bin:/x"})
        self.assertEqual(values, ["env-token-456", "file-value-123"])


class TestStagedInARealRepository(unittest.TestCase):
    """End to end through git, in a throwaway repository."""

    def test_env_example_staged_with_a_uuid_fails_then_passes_once_cleaned(self):
        import tempfile
        with tempfile.TemporaryDirectory() as repo:
            def git(*a):
                subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True)
            git("init", "-q")
            path = os.path.join(repo, ".env.example")
            with open(path, "wb") as f:
                f.write(CLEAN_TEMPLATE + FAKE_UUID.encode())
            git("add", ".env.example")
            self.assertEqual(cs.main(["--repo", repo]), 1)
            with open(path, "wb") as f:
                f.write(CLEAN_TEMPLATE)
            git("add", ".env.example")
            self.assertEqual(cs.main(["--repo", repo]), 0)


if __name__ == "__main__":
    unittest.main()
