"""Source packages must preserve code and reject escaping archive entries."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("source_release", Path(__file__).with_name("source-release.py"))
SOURCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOURCE)


class SourceArchiveTests(unittest.TestCase):
    def test_rejects_escape_and_links_before_writing(self):
        for name, kind in [("../outside", tarfile.REGTYPE), ("/outside", tarfile.REGTYPE), ("link", tarfile.SYMTYPE)]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                buffer = io.BytesIO()
                with tarfile.open(fileobj=buffer, mode="w") as archive:
                    entry = tarfile.TarInfo(name)
                    entry.type = kind
                    archive.addfile(entry)
                buffer.seek(0)
                with tarfile.open(fileobj=buffer) as archive:
                    with self.assertRaises(ValueError):
                        SOURCE.extract_source(archive, Path(folder))
                self.assertEqual(list(Path(folder).iterdir()), [])

    def test_archive_is_repeatable_and_keeps_executable_mode(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stage = root / "source"
            stage.mkdir()
            script = stage / "build.sh"
            script.write_bytes(b"#!/bin/sh\nexit 0\n")
            script.chmod(0o755)
            first, second = root / "a.tar.gz", root / "b.tar.gz"
            SOURCE.package(stage, first, "Al-Khandaq-1.0.3", 1234)
            script.touch()
            SOURCE.package(stage, second, "Al-Khandaq-1.0.3", 1234)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first) as archive:
                info = archive.getmember("Al-Khandaq-1.0.3/build.sh")
                self.assertEqual(info.mode, 0o755)
                self.assertEqual(archive.extractfile(info).read(), script.read_bytes())


if __name__ == "__main__":
    unittest.main()
