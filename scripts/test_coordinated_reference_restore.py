"""Streaming checkpoint verification and proof-input boundaries."""
import gzip
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('coordinated_checker',
    Path(__file__).with_name('check-coordinated-reference-restore.py'))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class CoordinatedEvidenceTests(unittest.TestCase):
    def check_archive(self, name='checkpoint/file', content=b'fixture', kind=tarfile.REGTYPE,
                      duplicate=False, declared_size=None):
        manifest = json.dumps({'files': {'file': {'sha256': hashlib.sha256(b'fixture').hexdigest(), 'bytes': 7}}}).encode()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'checkpoint.tar.gz'
            with tarfile.open(path, 'w:gz') as archive:
                member = tarfile.TarInfo(name)
                member.type = kind
                member.size = len(content) if declared_size is None else declared_size
                member.linkname = 'elsewhere'
                archive.addfile(member, io.BytesIO(content) if kind == tarfile.REGTYPE and declared_size is None else None)
                if duplicate:
                    archive.addfile(member, io.BytesIO(content))
                metadata = tarfile.TarInfo('checkpoint/manifest.json')
                metadata.size = len(manifest)
                archive.addfile(metadata, io.BytesIO(manifest))
            return checker.checkpoint_archive(path, hashlib.sha256(manifest).hexdigest())

    def test_streamed_members_match_the_manifest_without_extraction(self):
        self.assertEqual(self.check_archive()['files_verified'], 2)

    def test_traversal_and_foreign_members_reject(self):
        for name in ('../outside', '/checkpoint/file', 'checkpoint/../file', 'checkpoint\\file', 'foreign/file'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.check_archive(name=name)

    def test_link_and_device_members_reject(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.check_archive(kind=kind)

    def test_duplicate_members_reject(self):
        with self.assertRaises(ValueError):
            self.check_archive(duplicate=True)

    def test_large_declared_member_rejects_before_payload_read(self):
        with self.assertRaises(ValueError):
            self.check_archive(declared_size=(8 << 30) + 1)

    def test_altered_checkpoint_bytes_reject(self):
        with self.assertRaises(AssertionError):
            self.check_archive(content=b'changed')

    def test_database_digest_reads_compressed_capture(self):
        self.assertEqual(checker.compressed_digest(gzip.compress(b'fixture')), hashlib.sha256(b'fixture').hexdigest())

    def test_optimized_verification_rejects_before_opening_report(self):
        result = subprocess.run([sys.executable, '-O', str(Path(__file__).with_name(
            'check-coordinated-reference-restore.py')), 'unused-report.json'], capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('verification requires assertions', result.stderr)


if __name__ == '__main__':
    unittest.main()
