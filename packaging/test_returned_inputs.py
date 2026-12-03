import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('returned', Path(__file__).with_name('verify-returned-inputs.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ReturnedInputsTests(unittest.TestCase):
    def test_archive_rejects_escape_and_links_before_writing(self):
        for name, kind in [('../escaped', tarfile.REGTYPE), ('/absolute', tarfile.REGTYPE),
                           ('C:/absolute', tarfile.REGTYPE), ('dir\\escaped', tarfile.REGTYPE),
                           ('linked', tarfile.SYMTYPE), ('hardlink', tarfile.LNKTYPE)]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                archive = root / 'bad.tar.gz'
                with tarfile.open(archive, 'w:gz') as t:
                    good = tarfile.TarInfo('good'); good.size = 2
                    t.addfile(good, io.BytesIO(b'ok'))
                    bad = tarfile.TarInfo(name); bad.type = kind; bad.linkname = '../escaped'
                    t.addfile(bad)
                with self.assertRaises(ValueError):
                    m.extract(archive, root / 'out')
                self.assertFalse((root / 'out').exists())

    def test_manifest_rejects_duplicate_and_unexpected_programs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'agent').write_bytes(b'agent')
            line = hashlib.sha256(b'agent').hexdigest() + '  agent\n'
            (root / 'khandaq-binaries.sha256.sig').touch()
            for contents in [line + line, line.replace('agent\n', '../agent\n'), line.replace('agent\n', 'other\n')]:
                (root / 'khandaq-binaries.sha256').write_text(contents)
                with self.assertRaises(ValueError):
                    m.checked_manifest(root, ['agent'])

    def test_manifest_rejects_changed_signed_binary(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'agent').write_bytes(b'tampered')
            (root / 'khandaq-binaries.sha256').write_text(hashlib.sha256(b'original').hexdigest() + '  agent\n')
            (root / 'khandaq-binaries.sha256.sig').touch()
            with self.assertRaisesRegex(ValueError, 'hash mismatch'):
                m.checked_manifest(root, ['agent'])

    def test_linux_return_must_match_original_build_and_revision(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); original = root / 'o'; returned = root / 'r'
            binary = original / 'bin'; binary.mkdir(parents=True)
            signed = returned / 'linux'; signed.mkdir(parents=True)
            lines = []
            for name in m.PROGRAMS:
                (binary / name).write_bytes(name.encode())
                if name != 'khandaq-app':
                    lines.append(hashlib.sha256(name.encode()).hexdigest() + '  ' + name + '\n')
            manifest = ''.join(lines)
            (binary / 'khandaq-binaries.sha256').write_bytes(manifest.encode())
            kit = original / 'linux-1.0.3-stage1'; kit.mkdir()
            (kit / 'khandaq-binaries.sha256').write_bytes(manifest.encode())
            (kit / 'kit.json').write_text(json.dumps({'version':'1.0.3','commit':'a'*40,'stage':1,'files':{
                'khandaq-binaries.sha256':hashlib.sha256(manifest.encode()).hexdigest()}}))
            (signed / 'khandaq-binaries.sha256').write_bytes(manifest.encode())
            (signed / 'khandaq-binaries.sha256.sig').write_text('test-only-placeholder')
            descriptor = returned / 'RETURNED.json'
            descriptor.write_text(json.dumps({'version':'1.0.3','commit':'a'*40}))
            def pack(folder, name):
                path = root / name
                with tarfile.open(path, 'w:gz') as t:
                    for p in sorted(folder.rglob('*')):
                        if p.is_file(): t.add(p, arcname=p.relative_to(folder).as_posix())
                return path
            o = pack(original, 'original.tar.gz'); r = pack(returned, 'returned.tar.gz')
            m.prepare(o,r,root/'valid','linux','1.0.3','a'*40,m.digest(o))
            with self.assertRaisesRegex(ValueError, 'sealed owner handoff'):
                m.prepare(o,r,root/'bad-archive','linux','1.0.3','a'*40,'0'*64)
            descriptor.write_text(json.dumps({'version':'1.0.3','commit':'b'*40}))
            with self.assertRaisesRegex(ValueError, 'revision'):
                m.prepare(o,pack(returned,'wrong-revision.tar.gz'),root/'wrong','linux','1.0.3','a'*40,m.digest(o))
            descriptor.write_text(json.dumps({'version':'1.0.3','commit':'a'*40}))
            (signed / 'khandaq-binaries.sha256').write_text(manifest.replace('khandaq-agent', 'changed-agent'))
            with self.assertRaisesRegex(ValueError, 'differs from the original'):
                m.prepare(o,pack(returned,'changed.tar.gz'),root/'changed','linux','1.0.3','a'*40,m.digest(o))


if __name__ == '__main__':
    unittest.main()
