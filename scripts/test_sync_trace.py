"""Sync traces must not leak paths, invent completions or attach outside the lab."""
import unittest
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock
import sync_trace


class SyncTraceTests(unittest.TestCase):
    root='/var/lib/owaf-joint-1234abcd'
    def test_real_preflight_format_and_owned_file_roles(self):
        line='1794660871.752248 fsync(3<'+self.root+'/state/events.db>) = 0 <0.005987>'
        value=sync_trace.parse_line(line,self.root)
        self.assertEqual(value['kind'],'complete');self.assertEqual(value['role'],'events')
        self.assertEqual(value['seconds'],.005987);self.assertEqual(value['result'],0)
        journal=line.replace('/events.db>','/events.db-journal>')
        self.assertEqual(sync_trace.parse_line(journal,self.root)['role'],'journal')

    def test_errors_and_foreign_paths_do_not_expose_raw_paths(self):
        value=sync_trace.parse_line('1794660871.752248 fdatasync(4</private/secret-token>) = -1 EIO (Input/output error) <0.1>',self.root)
        self.assertEqual(value['kind'],'complete');self.assertEqual(value['errno'],'EIO')
        self.assertEqual(value['role'],'other');self.assertNotIn('secret-token',str(value))

    def test_incomplete_or_malformed_records_are_not_zero_latency_calls(self):
        for text in ['1794660871 fsync(3 <unfinished ...>','<... fsync resumed>) = 0',
                     '1794660871.1 fsync(3) = 0 <nan>','payload secret-token']:
            value=sync_trace.parse_line(text,self.root)
            self.assertNotEqual(value['kind'],'complete');self.assertNotIn('secret-token',str(value))

    def test_unowned_root_is_rejected_before_process_lookup_or_attach(self):
        command=Mock()
        with self.assertRaises(ValueError):sync_trace.start('/etc',{},command)
        command.assert_not_called()

    def test_trace_flag_cannot_attach_in_regular_qualification(self):
        result=subprocess.run([sys.executable,str(Path(__file__).with_name('qualify-browser-nat.py')),
            '--package','missing-package.tar','--wsl-fixture','missing-fixture.json','--trace-sync'],capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('sync trace requires I/O diagnostic mode',result.stderr)
