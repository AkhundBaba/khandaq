"""fetch_feeds.py keeps the YARA Forge rules encoded (no network: `get` is stubbed)."""
import hashlib
import io
import json
import pathlib
import tempfile
import unittest
import zipfile

import fetch_feeds
import kqrules

RULES = b"rule kq_test { strings: $a = \"kq-forge-marker\" condition: $a }\n"


def forge_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("packages/core/yara-rules-core.yar", RULES)
    return buf.getvalue()


class Forge(unittest.TestCase):
    def test_the_rules_are_written_encoded_only(self):
        data = forge_zip()
        api = {"tag_name": "v1", "assets": [{"name": fetch_feeds.FORGE_ASSET, "browser_download_url": "https://example.invalid/core.zip",
                                             "digest": "sha256:" + hashlib.sha256(data).hexdigest()}]}
        real = fetch_feeds.get
        fetch_feeds.get = lambda url, headers=None, **_: json.dumps(api).encode() if url == fetch_feeds.FORGE_API else data
        try:
            with tempfile.TemporaryDirectory() as out:
                run = fetch_feeds.Run(out)
                fetch_feeds.fetch_forge(run)
                files = [p for p in pathlib.Path(out).rglob("*") if p.is_file()]
                self.assertEqual([p.relative_to(out).as_posix() for p in files], ["forge/yara-rules-core.kqr"])
                self.assertNotIn(b"kq-forge-marker", files[0].read_bytes())
                self.assertEqual(kqrules.decode(files[0].read_bytes()), RULES)
                self.assertIn(hashlib.sha256(RULES).hexdigest(), run.record["files"]["forge/yara-rules-core.kqr"]["note"])
        finally:
            fetch_feeds.get = real


if __name__ == "__main__":
    unittest.main()
