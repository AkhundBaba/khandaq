"""Exercise CI classification against real Git history and file modes."""
import importlib.util
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("ci_scope", pathlib.Path(__file__).with_name("ci-scope.py"))
SCOPE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCOPE)


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.git("init", "-q")
        self.write("README.md", "Project\n")
        self.write("docs/guide.md", "Guide\n")
        self.write("crates/example/src/lib.rs", "// Code\n")
        self.write("packaging/build.sh", "#!/bin/sh\n")
        self.commit()
        self.base = self.git("rev-parse", "HEAD").decode().strip()

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
             "-c", "user.name=CI Test", "-c", "user.email=ci@example.invalid", *args],
            cwd=self.root, capture_output=True, check=True,
        ).stdout

    def write(self, name, content):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "Test change")

    def full_ci(self, merge_base=False):
        with mock.patch.object(SCOPE, "git", side_effect=self.git):
            return SCOPE.classify(self.base, "HEAD", merge_base)

    def test_root_and_nested_docs_skip_full_ci(self):
        self.write("GOVERNANCE.md", "Maintainers\n")
        self.write("docs/nested/guide.md", "د خندق لارښود\n")
        self.commit()
        self.assertFalse(self.full_ci())

    def test_deleted_document_skips_full_ci(self):
        (self.root / "docs/guide.md").unlink()
        self.commit()
        self.assertFalse(self.full_ci())

    def test_document_rename_skips_full_ci(self):
        self.git("mv", "docs/guide.md", "docs/renamed.md")
        self.commit()
        self.assertFalse(self.full_ci())

    def test_code_disguised_as_doc_rename_requires_full_ci(self):
        self.git("mv", "crates/example/src/lib.rs", "docs/moved.md")
        self.commit()
        self.assertTrue(self.full_ci())

    def test_unknown_and_build_inputs_require_full_ci(self):
        for path in ["crates/example/README.md", "Cargo.lock", "LICENSE",
                     "packaging/UPDATES.md", ".github/workflows/ci.yml",
                     "tools/ci-scope.py", "docs/run.sh", "new-file.md"]:
            with self.subTest(path=path):
                self.git("reset", "--hard", self.base)
                self.write(path, "Changed\n")
                self.commit()
                self.assertTrue(self.full_ci())

    def test_mixed_docs_and_code_require_full_ci(self):
        self.write("README.md", "New description\n")
        self.write("crates/example/src/lib.rs", "// Changed code\n")
        self.commit()
        self.assertTrue(self.full_ci())

    def test_empty_diff_requires_full_ci(self):
        self.assertTrue(self.full_ci())

    def test_executable_document_requires_full_ci(self):
        self.git("update-index", "--chmod=+x", "README.md")
        self.git("commit", "-qm", "Executable document")
        self.assertTrue(self.full_ci())

    def test_symlink_document_requires_full_ci(self):
        (self.root / "README.md").unlink()
        os.symlink("packaging/build.sh", self.root / "README.md")
        self.commit()
        self.assertTrue(self.full_ci())

    def test_whitespace_error_fails_document_check(self):
        self.write("README.md", "Trailing whitespace  \n")
        self.commit()
        with self.assertRaises(subprocess.CalledProcessError):
            self.full_ci()

    def test_binary_document_fails_document_check(self):
        self.write("README.md", "Text\0binary\n")
        self.commit()
        with self.assertRaises(ValueError):
            self.full_ci()

    def test_missing_revision_fails_closed(self):
        with mock.patch.object(SCOPE, "git", side_effect=self.git):
            with self.assertRaises(subprocess.CalledProcessError):
                SCOPE.classify("missing-commit", "HEAD")

    def test_pr_merge_base_ignores_unrelated_main_changes(self):
        self.git("checkout", "-qb", "pr")
        self.write("README.md", "PR description\n")
        self.commit()
        head = self.git("rev-parse", "HEAD").decode().strip()
        self.git("checkout", "--detach", self.base)
        self.write("crates/example/src/lib.rs", "// New main code\n")
        self.commit()
        self.base = self.git("rev-parse", "HEAD").decode().strip()
        self.git("checkout", "--detach", head)
        self.assertTrue(self.full_ci())
        self.assertFalse(self.full_ci(merge_base=True))


if __name__ == "__main__":
    unittest.main()
