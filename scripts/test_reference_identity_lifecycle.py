"""Canonical audit-chain and signed-token rejection boundaries."""
import base64
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

spec = importlib.util.spec_from_file_location('identity_lifecycle_checker',
    Path(__file__).with_name('check-reference-identity-lifecycle.py'))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


class LifecycleEvidenceTests(unittest.TestCase):
    def record(self):
        raw = (r'{"sequence":1,"id":"fixture","correlation":"change","time":"2026-11-17T10:00:00Z",'
               r'"operation":"account.activate","actor":"account administrator","outcome":"success",'
               r'"resource":"\u003cscope\u003e\u0026\u2028","hash":""}').encode()
        digest = hashlib.sha256(raw).hexdigest()
        return raw.replace(b'"hash":""', ('"hash":"' + digest + '"').encode()) + b'\n'

    def test_go_html_and_unicode_escaping_matches_the_audit_digest(self):
        records = checker.audit_chain(self.record())
        self.assertEqual(records[0]['resource'], '<scope>&\u2028')

    def test_changed_audit_resource_rejects(self):
        with self.assertRaises(AssertionError):
            checker.audit_chain(self.record().replace(b'scope', b'other'))

    def test_sequence_gap_rejects(self):
        with self.assertRaises(AssertionError):
            checker.audit_chain(self.record().replace(b'"sequence":1', b'"sequence":2'))

    def test_noncanonical_whitespace_and_incomplete_append_reject(self):
        for payload in (b' ' + self.record(), self.record().rstrip(b'\n')):
            with self.subTest(payload=payload), self.assertRaises(AssertionError):
                checker.audit_chain(payload)

    def test_unsigned_identity_token_rejects_before_key_lookup(self):
        header = base64.urlsafe_b64encode(b'{"alg":"none","kid":"fixture"}').rstrip(b'=')
        token = header + b'.e30.c2lnbmF0dXJl'
        with self.assertRaises(AssertionError):
            checker.signed_token(token, {}, {'kid': 'fixture'})

    def test_invalid_compact_token_characters_reject(self):
        for payload in ('a=', 'a/b', '', 'a.b'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                checker.decode_segment(payload)

    def test_oversized_identity_token_rejects(self):
        with self.assertRaises(ValueError):
            checker.signed_token(b'a' * 65537, {}, {})

    def test_optimized_verification_rejects_before_reading_evidence(self):
        result = subprocess.run([sys.executable, '-O', str(Path(__file__).with_name(
            'check-reference-identity-lifecycle.py')), 'unused-report.json'], capture_output=True, text=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('verification requires assertions', result.stderr)


if __name__ == '__main__':
    unittest.main()
