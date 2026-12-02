"""Removing the service may clean an empty runtime directory, never its files."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class RuntimeCleanupTests(unittest.TestCase):
    def test_only_empty_propagation_directory_is_removed(self):
        source = (Path(__file__).parent / "linux/deb/khandaq/postrm").read_text()
        for populated in [False, True]:
            with self.subTest(populated=populated), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                runtime = root / "propagate"
                runtime.mkdir()
                if populated:
                    (runtime / "keep").write_text("leave systemd state alone")
                script = root / "postrm"
                script.write_text(source.replace("DATA=/var/lib/khandaq", "DATA=" + str(root / "data"))
                                  .replace("/run/systemd/propagate/khandaq-agent.service", str(runtime)))
                binary = root / "bin"
                binary.mkdir()
                systemctl = binary / "systemctl"
                systemctl.write_text("#!/bin/sh\nexit 0\n")
                systemctl.chmod(0o755)
                env = {**os.environ, "PATH": str(binary) + os.pathsep + os.environ.get("PATH", "")}
                subprocess.run(["sh", str(script), "remove"], env=env, check=True, capture_output=True)
                self.assertEqual(runtime.exists(), populated)
                if populated:
                    self.assertEqual((runtime / "keep").read_text(), "leave systemd state alone")


if __name__ == "__main__":
    unittest.main()
