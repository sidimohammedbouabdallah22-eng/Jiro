from pathlib import Path
from contextlib import closing
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import reference_guest_status as guest


class BootFreshness(unittest.TestCase):
    def observe(self, sample, poll):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for name in ['evidence','alerts','supervisor']:(root/name).mkdir()
            with closing(sqlite3.connect(root/'evidence/evidence.db')) as db,db:
                db.executescript('CREATE TABLE samples(started REAL,finished REAL,healthy INTEGER); CREATE TABLE entry(mode TEXT);')
                db.execute('INSERT INTO samples VALUES(?,?,1)',(sample-1,sample))
                db.execute("INSERT INTO entry VALUES('lab_observation')")
            for name in ['alerts','supervisor']:
                with closing(sqlite3.connect(root/name/'outbox.db')) as db,db:
                    db.executescript('CREATE TABLE meta(last_poll REAL); CREATE TABLE outbox(acked INTEGER);')
                    db.execute('INSERT INTO meta VALUES(?)',(poll,))
            with patch.object(guest,'ROOT',root),patch.object(guest,'boot_metadata',return_value=(100,'new-boot')),patch.object(guest.time,'time',return_value=150),patch.object(guest.subprocess,'run',return_value=SimpleNamespace(returncode=0)):
                return guest.status()

    def test_previous_boot_sample_cannot_report_recovered(self):
        value=self.observe(90,120)
        self.assertFalse(value['healthy'])
        self.assertFalse(value['checks']['sample'])

    def test_previous_boot_watchdog_polls_cannot_report_recovered(self):
        value=self.observe(110,90)
        self.assertFalse(value['healthy'])
        self.assertFalse(value['checks']['alerts'])
        self.assertFalse(value['checks']['supervisor'])

    def test_current_boot_samples_and_polls_pass(self):
        value=self.observe(110,120)
        self.assertTrue(value['healthy'])
        self.assertEqual(value['boot_epoch'],100)
        self.assertEqual(value['boot_id'],'new-boot')

    def test_future_timestamps_are_rejected(self):
        self.assertFalse(self.observe(151,120)['healthy'])
        self.assertFalse(self.observe(110,151)['healthy'])


if __name__=='__main__':unittest.main()
