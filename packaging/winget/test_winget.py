"""python -m unittest discover -s packaging/winget"""
import pathlib
import tempfile
import unittest

import winget


class Winget(unittest.TestCase):
    def test_three_files_and_pr(self):
        with tempfile.TemporaryDirectory() as d:
            msi = pathlib.Path(d) / "AlKhandaq-1.1.0-x64.msi"
            msi.write_bytes(b"msi")
            out = pathlib.Path(d) / "w"
            winget.main(["--version", "1.1.0", "--msi", str(msi), "--out", str(out),
                         "--product-code", "{11111111-2222-3333-4444-555555555555}", "--date", "2026-11-13"])
            folder = out / "manifests/a/AkhundBaba/AlKhandaq/1.1.0"
            names = sorted(p.name for p in folder.iterdir())
            self.assertEqual(names, ["AkhundBaba.AlKhandaq.installer.yaml", "AkhundBaba.AlKhandaq.locale.en-US.yaml", "AkhundBaba.AlKhandaq.yaml"])
            inst = (folder / "AkhundBaba.AlKhandaq.installer.yaml").read_text(encoding="utf-8")
            self.assertIn("InstallerSha256: 0FC72CF5", inst.replace(winget.hashlib.sha256(b"msi").hexdigest().upper(), "0FC72CF5"))
            self.assertIn("InstallerUrl: https://downloads.al-khandaq.com/releases/1.1.0/AlKhandaq-1.1.0-x64.msi", inst)
            self.assertIn('ProductCode: "{11111111-2222-3333-4444-555555555555}"', inst)
            for f in folder.iterdir():
                t = f.read_text(encoding="utf-8")
                self.assertIn("PackageVersion: 1.1.0", t)
                self.assertTrue(t.rstrip().endswith("ManifestVersion: 1.9.0"))
                self.assertNotIn("\t", t)
            pr = (out / "PULL_REQUEST.md").read_text(encoding="utf-8")
            self.assertIn("version 1.1.0", pr)
            self.assertNotIn("{sha256}", pr)

    def test_bad_input(self):
        with self.assertRaises(SystemExit):
            winget.main(["--version", "v1", "--msi", "x", "--out", "y"])


if __name__ == "__main__":
    unittest.main()
