"""Archive and promotion boundaries for the private management evidence checker."""
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('reference_management',Path(__file__).with_name('check-reference-management-evidence.py'))
checker=importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class ManagementEvidenceTests(unittest.TestCase):
    def archive(self,members):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'capture.tar.gz'
            with tarfile.open(path,'w:gz') as archive:
                for member,payload in members:
                    archive.addfile(member,io.BytesIO(payload) if payload else None)
            return checker.archive_files(path)

    def test_regular_capture_member_is_read_without_extraction(self):
        member=tarfile.TarInfo('management/example.json')
        member.size=2
        self.assertEqual(self.archive([(member,b'{}')]),{'management/example.json':b'{}'})

    def test_unsafe_member_names_reject(self):
        for name in ('../outside','/management/outside','management/../outside','sources\\outside','foreign/file'):
            with self.subTest(name=name),self.assertRaises(ValueError):
                self.archive([(tarfile.TarInfo(name),b'')])

    def test_links_and_special_members_reject(self):
        for kind in (tarfile.SYMTYPE,tarfile.LNKTYPE,tarfile.FIFOTYPE,tarfile.CHRTYPE):
            member=tarfile.TarInfo('management/link')
            member.type=kind
            member.linkname='other'
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                self.archive([(member,b'')])

    def test_duplicate_member_rejects(self):
        member=tarfile.TarInfo('management/duplicate')
        with self.assertRaises(ValueError):
            self.archive([(member,b''),(member,b'')])

    def test_large_member_rejects_before_reading_payload(self):
        member=tarfile.TarInfo('management/large')
        member.size=65<<20
        with self.assertRaises(ValueError):
            self.archive([(member,b'')])

    def test_reference_capture_cannot_promote_business_readiness(self):
        fields=('actual_deployment_qualified','business_pilot_started','platform_stability_qualified',
                'capacity_qualification','identity_provider_qualified','human_factor_custody_qualified')
        baseline=dict(passed=True,scope='local-reference-management-qualification',**dict.fromkeys(fields,False))
        for field in fields:
            with self.subTest(field=field),self.assertRaises(AssertionError):
                checker.proof(dict(baseline,**{field:True}),{})

    def test_optimized_verification_rejects(self):
        result=subprocess.run([sys.executable,'-O',str(Path(__file__).with_name('check-reference-management-evidence.py')),
            'unused-report.json'],capture_output=True,text=True,timeout=20)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('verification requires assertions',result.stderr)


if __name__=='__main__':
    unittest.main()
