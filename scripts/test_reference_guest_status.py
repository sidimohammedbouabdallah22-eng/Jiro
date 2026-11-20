from pathlib import Path
from contextlib import closing
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import reference_guest_status as guest


class BootFreshness(unittest.TestCase):
    def observe(self, sample, poll, overlap=False):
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
            clock={'now':150}
            def services(*args,**kwargs):
                if overlap:
                    # A real writer finishes after status starts, before its DB reads.
                    with closing(sqlite3.connect(root/'evidence/evidence.db')) as db,db:
                        db.execute('UPDATE samples SET finished=150.005')
                    for name in ['alerts','supervisor']:
                        with closing(sqlite3.connect(root/name/'outbox.db')) as db,db:
                            db.execute('UPDATE meta SET last_poll=150.005')
                    clock['now']=150.01
                return SimpleNamespace(returncode=0)
            with patch.object(guest,'ROOT',root),patch.object(guest,'boot_metadata',return_value=(100,'new-boot')),patch.object(guest.time,'time',side_effect=lambda:clock['now']),patch.object(guest.subprocess,'run',side_effect=services):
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

    def test_overlapping_sample_and_watchdog_poll_are_not_future(self):
        value=self.observe(110,120,overlap=True)
        self.assertTrue(value["healthy"])
        self.assertGreaterEqual(value["sample_age_seconds"],0)

    def test_future_timestamps_are_rejected(self):
        self.assertFalse(self.observe(151,120)['healthy'])
        self.assertFalse(self.observe(110,151)['healthy'])


if __name__=='__main__':unittest.main()
