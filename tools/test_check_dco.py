"""DCO regressions using Git's actual trailer parser."""
import importlib.util
import contextlib
import io
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("check_dco", pathlib.Path(__file__).with_name("check-dco.py"))
DCO = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DCO)


class SignoffTests(unittest.TestCase):
    def missing(self, body):
        return DCO.missing_signoffs("Example Developer", "dev@example.com", body)

    def test_author_signoff(self):
        self.assertFalse(self.missing("Fix\n\nSigned-off-by: Example Developer <dev@example.com>\n"))

    def test_missing_signoff(self):
        self.assertTrue(self.missing("Fix\n\nNo certification.\n"))

    def test_another_person_cannot_sign_for_author(self):
        self.assertTrue(self.missing("Fix\n\nSigned-off-by: Other Person <other@example.com>\n"))

    def test_coauthor_needs_own_signoff(self):
        self.assertTrue(self.missing("Fix\n\nCo-authored-by: Other Person <other@example.com>\nSigned-off-by: Example Developer <dev@example.com>\n"))

    def test_both_authors_signed(self):
        self.assertFalse(self.missing("Fix\n\nCo-authored-by: Other Person <other@example.com>\nSigned-off-by: Other Person <other@example.com>\nSigned-off-by: Example Developer <dev@example.com>\n"))

    def test_malformed_coauthor_is_not_silently_ignored(self):
        self.assertTrue(self.missing("Fix\n\nCo-authored-by: not-an-identity\nSigned-off-by: Example Developer <dev@example.com>\n"))

    def test_email_case_and_unicode_name(self):
        self.assertFalse(DCO.missing_signoffs("Émile Example", "dev@example.com", "Fix\n\nSigned-off-by: Émile Example <DEV@example.com>\n"))

    def test_signature_in_prose_is_not_a_trailer(self):
        self.assertTrue(self.missing("Fix\n\nAn example is Signed-off-by: Example Developer <dev@example.com>.\n\nMore prose follows.\n"))

    def test_dependabot_identity_is_exempt(self):
        email = "49699333+dependabot[bot]@users.noreply.github.com"
        self.assertFalse(DCO.missing_signoffs("dependabot[bot]", email, "Bump\n\nSigned-off-by: dependabot[bot] <support@github.com>\n"))

    def test_same_name_other_email_still_checked(self):
        self.assertTrue(DCO.missing_signoffs("dependabot[bot]", "evil@example.com", "Bump\n"))
        self.assertTrue(DCO.missing_signoffs("Someone", "49699333+dependabot[bot]@users.noreply.github.com", "Bump\n"))


class CommitRangeTests(unittest.TestCase):
    def test_only_new_commits_are_checked_and_amended_signoff_passes(self):
        with tempfile.TemporaryDirectory() as folder:
            def git(*args, input_text=None):
                return subprocess.run(
                    ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                     "-c", "user.name=Example Developer", "-c", "user.email=dev@example.com", *args],
                    cwd=folder, input=input_text, capture_output=True, text=True, check=True,
                ).stdout
            git("init", "-q")
            git("commit", "--allow-empty", "-m", "Unsigned historical baseline")
            base = git("rev-parse", "HEAD").strip()
            git("commit", "--allow-empty", "-m", "Unsigned new change")
            with mock.patch.object(DCO, "git", side_effect=git), contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(DCO.check(base, "HEAD"), 1)
                git("commit", "--amend", "--allow-empty", "--no-edit", "--signoff")
                self.assertEqual(DCO.check(base, "HEAD"), 0)


if __name__ == "__main__":
    unittest.main()
