"""Tests for kqrules.py: the same bytes as khandaq_av::updater::encode_rules."""
import hashlib
import json
import pathlib
import tempfile
import unittest

import kqrules
import publish_content

# Harmless marker text; the Rust test `encoding_matches_the_python_tooling`
# in crates/khandaq-av/src/updater.rs checks the same vector.
PLAIN = b"kq-marker-0042x\n"
VECTOR = "4b5152554c4553314f587fe121f30a03135500f2a5a31b5e276a0295cd83b04bfffff1f10ceb183a11390cf783c1e86815b0cec14d7ebc5e"


def entry(path, data):
    return {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def rules_artifact(plain):
    enc = kqrules.encode(plain)
    a = dict(entry("rules/forge.yar", plain), role="rules")
    a["encoded"] = dict(entry("rules/forge.kqr", enc), encoding=kqrules.ENCODING)
    return a, enc


class Codec(unittest.TestCase):
    def test_vector_round_trip_and_no_plain_text(self):
        enc = kqrules.encode(PLAIN)
        self.assertEqual(enc.hex(), VECTOR)
        self.assertNotIn(b"kq-marker", enc)
        self.assertEqual(kqrules.decode(enc), PLAIN)
        self.assertEqual(kqrules.decode(kqrules.encode(b"")), b"")
        big = b"rule r { condition: false }\n" * 5000
        self.assertEqual(kqrules.decode(kqrules.encode(big)), big)

    def test_damaged_foreign_and_truncated_are_refused(self):
        enc = bytearray(kqrules.encode(PLAIN))
        enc[-1] ^= 1
        for bad in (bytes(enc), PLAIN, kqrules.encode(PLAIN)[:20]):
            with self.assertRaises(ValueError):
                kqrules.decode(bad)

    def test_plain_of_checks_both_hashes_before_and_after_decoding(self):
        a, enc = rules_artifact(PLAIN)
        self.assertEqual(kqrules.plain_of(a, enc), PLAIN)
        with self.assertRaises(ValueError):  # not the signed encoded bytes
            kqrules.plain_of(a, kqrules.encode(b"kq-other\n"))
        wrong = dict(a, sha256="0" * 64)  # decodes, but not to the signed plain text
        with self.assertRaises(ValueError):
            kqrules.plain_of(wrong, enc)
        self.assertIsNone(kqrules.known(dict(a, encoded=dict(a["encoded"], encoding="future"))))


class ServerPlain(unittest.TestCase):
    def test_the_plain_server_copy_comes_from_memory(self):
        a, enc = rules_artifact(PLAIN)
        with tempfile.TemporaryDirectory() as d:
            chd = pathlib.Path(d) / "content/stable"
            (chd / "rules").mkdir(parents=True)
            (chd / "rules/forge.kqr").write_bytes(enc)
            (chd / "manifest.json").write_text(json.dumps({"artifacts": [a]}))
            self.assertEqual(publish_content.server_plain(chd, "content/stable"), [("content/stable/rules/forge.yar", PLAIN)])
            self.assertFalse((chd / "rules/forge.yar").exists())
            (chd / "rules/forge.kqr").write_bytes(kqrules.encode(b"kq-swapped\n"))
            with self.assertRaises(ValueError):
                publish_content.server_plain(chd, "content/stable")


if __name__ == "__main__":
    unittest.main()
