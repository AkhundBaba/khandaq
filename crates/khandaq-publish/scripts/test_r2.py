"""Tests for r2.py: python -m unittest discover -s crates/khandaq-publish/scripts"""
import pathlib
import tempfile
import unittest

import r2


def tree(root, files):
    for rel in files:
        p = pathlib.Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(rel, encoding="utf-8")


FILES = [
    "stable/timestamp.json", "stable/timestamp.json.sig", "stable/manifest.json", "stable/manifest.json.sig",
    "stable/1.1.0/AlKhandaq-1.1.0-x64.msi",
    "content/stable/manifest.json", "content/stable/manifest.json.sig",
    "content/stable/timestamp.json", "content/stable/timestamp.json.sig",
    "content/stable/rules/forge.yar", "content/stable/bundles/2026.11.13.1.kqbundle",
    "apt/dists/stable/InRelease", "apt/dists/stable/Release", "apt/dists/stable/Release.gpg",
    "apt/dists/stable/main/binary-amd64/Packages", "apt/pool/main/k/khandaq/khandaq_1.1.0-1_amd64.deb",
    "yum/repodata/repomd.xml", "yum/repodata/repomd.xml.asc", "yum/repodata/abc-primary.xml.gz",
    "yum/khandaq-1.1.0-1.x86_64.rpm",
    "releases/1.1.0/SHA256SUMS-windows.txt", "releases/latest.json",
]


class Order(unittest.TestCase):
    def test_signed_files_come_last_in_the_contract_order(self):
        with tempfile.TemporaryDirectory() as d:
            tree(d, FILES)
            order = r2.plan(d)
        pos = {k: i for i, k in enumerate(order)}
        for ch in ("stable", "content/stable"):
            self.assertLess(pos[f"{ch}/manifest.json.sig"], pos[f"{ch}/manifest.json"])
            self.assertLess(pos[f"{ch}/manifest.json"], pos[f"{ch}/timestamp.json.sig"])
            self.assertLess(pos[f"{ch}/timestamp.json.sig"], pos[f"{ch}/timestamp.json"])
        # Every artifact before any manifest; every manifest before any timestamp.
        first_manifest = min(pos[k] for k in FILES if k.endswith("manifest.json.sig"))
        for k in ("stable/1.1.0/AlKhandaq-1.1.0-x64.msi", "content/stable/rules/forge.yar", "apt/pool/main/k/khandaq/khandaq_1.1.0-1_amd64.deb"):
            self.assertLess(pos[k], first_manifest)
        self.assertLess(max(pos[k] for k in FILES if k.endswith("manifest.json")), min(pos[k] for k in FILES if k.endswith("timestamp.json.sig")))
        # Repository indexes after their packages; signatures before the index they sign.
        self.assertLess(pos["apt/dists/stable/main/binary-amd64/Packages"], pos["apt/dists/stable/Release.gpg"])
        self.assertLess(pos["apt/dists/stable/Release.gpg"], pos["apt/dists/stable/Release"])
        self.assertLess(pos["yum/repodata/abc-primary.xml.gz"], pos["yum/repodata/repomd.xml"])
        self.assertEqual(order[-1], "stable/timestamp.json")

    def test_cache_headers(self):
        c = r2.cache_control
        self.assertEqual(c("stable/1.1.0/AlKhandaq-1.1.0-x64.msi"), r2.IMMUTABLE)
        self.assertEqual(c("stable/manifest.json"), r2.FRESH)
        self.assertEqual(c("content/stable/timestamp.json.sig"), r2.FRESH)
        self.assertEqual(c("content/stable/rules/forge.yar"), r2.SHORT)
        self.assertEqual(c("content/stable/bundles/x.kqbundle"), r2.IMMUTABLE)
        self.assertEqual(c("content/stable/bundles/index.json"), r2.FRESH)
        self.assertEqual(c("apt/pool/main/k/khandaq/k.deb"), r2.IMMUTABLE)
        self.assertEqual(c("apt/dists/stable/InRelease"), r2.FRESH)
        self.assertEqual(c("yum/repodata/repomd.xml"), r2.FRESH)
        self.assertEqual(c("yum/repodata/abc-primary.xml.gz"), r2.IMMUTABLE)
        self.assertEqual(c("releases/1.1.0/SHA256SUMS-windows.txt"), r2.IMMUTABLE)
        self.assertEqual(c("releases/latest.json"), r2.FRESH)
        self.assertEqual(r2.content_type("apt/dists/stable/Release"), "text/plain; charset=utf-8")
        self.assertEqual(r2.content_type("x/AlKhandaq.msi"), "application/x-msi")

    def test_website_downloads_are_attachments(self):
        d = r2.content_disposition
        # Text-like release files would otherwise open in the browser.
        self.assertEqual(d("releases/1.0.2/install.sh"), 'attachment; filename="install.sh"')
        self.assertEqual(d("releases/1.0.2/SHA256SUMS-linux.txt"), 'attachment; filename="SHA256SUMS-linux.txt"')
        self.assertEqual(d("releases/1.0.2/SHA256SUMS-linux.txt.sig"), 'attachment; filename="SHA256SUMS-linux.txt.sig"')
        self.assertEqual(d("releases/1.0.2/AlKhandaq-1.0.2-x64.msi"), 'attachment; filename="AlKhandaq-1.0.2-x64.msi"')
        # Files the app fetches keep no disposition.
        self.assertIsNone(d("releases/latest.json"))
        self.assertIsNone(d("stable/manifest.json"))
        self.assertIsNone(d("content/stable/bundles/index.json"))
        self.assertIsNone(d("apt/dists/stable/InRelease"))


class Backends(unittest.TestCase):
    def test_folder_round_trip(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dest, tempfile.TemporaryDirectory() as out:
            tree(src, FILES)
            r2.upload(src, dest)
            self.assertEqual(r2.Folder(dest).list("content/stable/bundles"), ["content/stable/bundles/2026.11.13.1.kqbundle"])
            b = r2.backend(dest)
            self.assertTrue(b.get("stable/manifest.json", pathlib.Path(out) / "m.json"))
            self.assertFalse(b.get("beta/manifest.json", pathlib.Path(out) / "n.json"))
            b.delete("content/stable/bundles/2026.11.13.1.kqbundle")
            self.assertEqual(b.list("content/stable/bundles"), [])

    def test_s3_commands_carry_headers_and_endpoint(self):
        calls = []

        class R:
            returncode, stdout, stderr = 0, '{"Contents": [{"Key": "al-khandaq/content/stable/bundles/a.kqbundle"}]}', ""

        def run(cmd, **_):
            calls.append(cmd)
            return R()

        import os
        os.environ["S3_ENDPOINT"] = "https://acct.r2.cloudflarestorage.com"
        try:
            s = r2.S3("s3://bucket/al-khandaq", run=run)
        finally:
            del os.environ["S3_ENDPOINT"]
        s.put("f.msi", "stable/1.1.0/f.msi", "application/x-msi", r2.IMMUTABLE)
        self.assertEqual(calls[0][:3], ["aws", "--endpoint-url", "https://acct.r2.cloudflarestorage.com"])
        self.assertIn("al-khandaq/stable/1.1.0/f.msi", calls[0])
        self.assertIn(r2.IMMUTABLE, calls[0])
        self.assertNotIn("--content-disposition", calls[0])
        s.put("install.sh", "releases/1.0.2/install.sh", "text/x-shellscript", r2.IMMUTABLE, 'attachment; filename="install.sh"')
        self.assertEqual(calls[1][-2:], ["--content-disposition", 'attachment; filename="install.sh"'])
        calls.clear()
        self.assertEqual(s.list("content/stable/bundles/"), ["content/stable/bundles/a.kqbundle"])

    def test_extra_files_go_up_from_memory_in_order(self):
        calls = []

        class R:
            returncode, stdout, stderr = 0, "", ""

        def run(cmd, **kw):
            calls.append((cmd, kw.get("input")))
            return R()

        with tempfile.TemporaryDirectory() as src:
            tree(src, ["content/stable/manifest.json", "content/stable/rules/forge.kqr"])
            s = r2.S3("s3://bucket/al-khandaq", run=run)
            r2.backend = lambda dest, s=s: s  # noqa: E731 - this test only
            try:
                r2.upload(src, "s3://bucket/al-khandaq", extra=[("content/stable/rules/forge.yar", b"plain text")])
            finally:
                import importlib
                importlib.reload(r2)
        keys = [next(a for a in c if "al-khandaq/" in a) for c, _ in calls]
        self.assertLess(keys.index("s3://bucket/al-khandaq/content/stable/rules/forge.yar"), keys.index("al-khandaq/content/stable/manifest.json"))
        cmd, data = next((c, d) for c, d in calls if "cp" in c)
        self.assertEqual((cmd[1:4], data), (["s3", "cp", "-"], b"plain text"))
        self.assertIn(r2.SHORT, cmd)

    def test_a_windows_folder_never_gets_plain_rule_text(self):
        with tempfile.TemporaryDirectory() as dest:
            r2.Folder(dest).put_bytes(b"plain", "content/stable/rules/forge.yar", "text/plain", r2.SHORT)
            self.assertEqual((pathlib.Path(dest) / "content/stable/rules/forge.yar").is_file(), r2.os.name != "nt")


if __name__ == "__main__":
    unittest.main()
