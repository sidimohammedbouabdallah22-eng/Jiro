import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch

if os.name=='nt':
    with patch.dict(sys.modules,pwd=Mock()):import m4_joint_business_guest as guest
else:import m4_joint_business_guest as guest


class ColdCaptureTests(unittest.TestCase):
    def test_absent_or_empty_regular_sidecars_are_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'events.db'
            guest.require_cold_database(path)
            for suffix in ['-journal','-wal','-shm']:Path(str(path)+suffix).touch()
            guest.require_cold_database(path)

    def test_even_zero_header_nonempty_journal_is_retained_and_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'events.db';journal=Path(str(path)+'-journal')
            journal.write_bytes(bytes(512))
            with self.assertRaisesRegex(RuntimeError,'blocks evidence capture'):guest.require_cold_database(path)
            self.assertEqual(journal.read_bytes(),bytes(512))

    def test_nonregular_sidecar_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'events.db';Path(str(path)+'-wal').mkdir()
            with self.assertRaisesRegex(RuntimeError,'unsafe'):guest.require_cold_database(path)


if __name__=='__main__':unittest.main()
