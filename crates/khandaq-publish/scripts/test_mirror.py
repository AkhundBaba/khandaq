"""Tests for mirror.py (signatures are checked in the dry run with khandaq-publish)."""
import hashlib
import json
import pathlib
import tempfile
import unittest

import kqrules
import mirror
from test_kqrules import PLAIN, rules_artifact


def publish(root, prefix, kind, artifacts):
    d = pathlib.Path(root) / prefix
    arts = []
    for rel, data, platform in artifacts:
        (d / rel).parent.mkdir(parents=True, exist_ok=True)
        (d / rel).write_bytes(data)
        arts.append({"path": rel, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "platform": platform})
    m = json.dumps({"schema": 2, "kind": kind, "version": "1.1.0", "artifacts": arts}).encode()
    (d / "manifest.json").write_bytes(m)
    (d / "manifest.json.sig").write_text("KQM1.x")
    (d / "timestamp.json").write_text(json.dumps({"manifest": {"sha256": hashlib.sha256(m).hexdigest()}}))
    (d / "timestamp.json.sig").write_text("KQT1.x")


class Mirror(unittest.TestCase):
    def test_copies_checks_and_filters(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
            publish(src, "stable", "release", [("1.1.0/a.msi", b"msi", "windows-x86_64"), ("1.1.0/a.deb", b"deb", "linux-x86_64")])
            publish(src, "content/stable", "content", [("rules/forge.yar", b"rule x {condition: false}", None)])
            self.assertEqual(mirror.main(["--base", src, "--out", out, "--platform", "windows-x86_64"]), 0)
            o = pathlib.Path(out)
            self.assertTrue((o / "stable/1.1.0/a.msi").is_file())
            self.assertFalse((o / "stable/1.1.0/a.deb").exists())
            self.assertTrue((o / "content/stable/rules/forge.yar").is_file())
            self.assertTrue((o / "content/stable/timestamp.json").is_file())
            # A tampered artifact on the server is refused.
            (pathlib.Path(src) / "stable/1.1.0/a.msi").write_bytes(b"evil")
            (o / "stable/1.1.0/a.msi").unlink()
            with self.assertRaises(ValueError):
                mirror.main(["--base", src, "--out", out])

    def test_unsafe_paths_and_mid_upload(self):
        for bad in ("../x", "/x", "a\\b","C:/x", "a//b"):
            with self.assertRaises(ValueError):
                mirror.safe(bad)
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
            publish(src, "stable", "release", [("1.1.0/a.msi", b"msi", "windows-x86_64")])
            (pathlib.Path(src) / "stable/timestamp.json").write_text('{"manifest": {"sha256": "00"}}')
            with self.assertRaises(ValueError):
                mirror.main(["--base", src, "--out", out, "--no-content"])
            self.assertEqual(mirror.main(["--base", src, "--out", out, "--channel", "beta"]), 1)


def publish_encoded(root, prefix, server_has_encoded=True):
    """A content channel as the server holds it: plain and (optionally) encoded rules."""
    d = pathlib.Path(root) / prefix
    a, enc = rules_artifact(PLAIN)
    (d / "rules").mkdir(parents=True, exist_ok=True)
    (d / "rules/forge.yar").write_bytes(PLAIN)
    if server_has_encoded:
        (d / "rules/forge.kqr").write_bytes(enc)
    m = json.dumps({"schema": 2, "kind": "content", "version": "2026.11.19.1", "artifacts": [a]}).encode()
    (d / "manifest.json").write_bytes(m)
    (d / "manifest.json.sig").write_text("KQM1.x")
    (d / "timestamp.json").write_text(json.dumps({"manifest": {"sha256": hashlib.sha256(m).hexdigest()}}))
    (d / "timestamp.json.sig").write_text("KQT1.x")


def plain_files(root):
    return [p for p in pathlib.Path(root).rglob("*") if p.is_file() and b"kq-marker" in p.read_bytes()]


class EncodedRules(unittest.TestCase):
    def test_the_mirror_holds_no_plain_rule_text(self):
        for server_has_encoded in (True, False):
            with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
                publish_encoded(src, "content/stable", server_has_encoded)
                # An export made before 1.0.3 left the plain file: it goes.
                stale = pathlib.Path(out) / "content/stable/rules/forge.yar"
                stale.parent.mkdir(parents=True)
                stale.write_bytes(PLAIN)
                self.assertEqual(mirror.main(["--base", src, "--out", out, "--no-release"]), 0)
                o = pathlib.Path(out) / "content/stable"
                self.assertEqual(kqrules.decode((o / "rules/forge.kqr").read_bytes()), PLAIN)
                self.assertFalse(stale.exists())
                self.assertEqual(plain_files(out), [])
                # Run again: unchanged, still no plain text.
                self.assertEqual(mirror.main(["--base", src, "--out", out, "--no-release"]), 0)
                self.assertEqual(plain_files(out), [])

    def test_legacy_plain_keeps_both(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
            publish_encoded(src, "content/stable")
            self.assertEqual(mirror.main(["--base", src, "--out", out, "--no-release", "--legacy-plain"]), 0)
            o = pathlib.Path(out) / "content/stable/rules"
            self.assertEqual((o / "forge.yar").read_bytes(), PLAIN)
            self.assertTrue((o / "forge.kqr").is_file())

    def test_a_tampered_encoded_copy_is_refused(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as out:
            publish_encoded(src, "content/stable")
            (pathlib.Path(src) / "content/stable/rules/forge.kqr").write_bytes(kqrules.encode(b"kq-swapped"))
            with self.assertRaises(ValueError):
                mirror.main(["--base", src, "--out", out, "--no-release"])
            self.assertFalse((pathlib.Path(out) / "content/stable/rules/forge.kqr").exists())


if __name__ == "__main__":
    unittest.main()
