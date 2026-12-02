"""Regression checks for release-key isolation; no private fixture files needed."""
import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location("check_release", pathlib.Path(__file__).with_name("check-release.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class ReleaseCheckTests(unittest.TestCase):
    def run_check(self, contents, leaks=()):
        with tempfile.TemporaryDirectory() as folder:
            binary = pathlib.Path(folder) / "synthetic-binary"
            binary.write_bytes(contents)
            with mock.patch.object(CHECK, "feature_leaks", return_value=list(leaks)):
                return CHECK.main([str(binary)])

    def test_serialized_signing_seed_is_rejected(self):
        self.assertEqual(self.run_check(b"binary\x00KQS1." + b"A" * 43 + b"\x00"), 1)

    def test_format_string_without_secret_is_allowed(self):
        self.assertEqual(self.run_check(b"binary\x00KQS1.{}\x00"), 0)

    def test_test_feature_in_normal_dependencies_is_rejected(self):
        self.assertEqual(self.run_check(b"clean", ["khandaq-agent"]), 1)


if __name__ == "__main__":
    unittest.main()
