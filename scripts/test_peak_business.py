"""Regression coverage for load accounting and marker reconciliation."""
import json
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import unittest

from peak_business import assess_business, sha, verify_delivery


class PeakBusinessTests(unittest.TestCase):
    def test_each_application_needs_valid_reads_and_markers(self):
        rows = []
        for app in ('dolibarr', 'prestashop'):
            rows += [dict(app=app, role='business', scheduled_ms=20, status=200, valid=True)] * 6
            rows.append(dict(app=app, role='marker', status=403, valid=True))
        self.assertTrue(assess_business(rows, [], 2, 3)['passed'])
        self.assertFalse(assess_business(rows[:-1], [], 2, 3)['passed'])
        self.assertFalse(assess_business(rows, ['TimeoutError'], 2, 3)['passed'])

    def test_marker_receipt_matches_the_gateway_event_id(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            data = json.dumps(dict(id='marker-id', application_id='dolibarr',
                                   path='/jiro-peak-marker', status=403))
            for name, table in [('events.db', 'events'), ('collector.db', 'collected_events')]:
                db = sqlite3.connect(out / name)
                try:
                    db.execute(f'CREATE TABLE {table} (id TEXT, data TEXT)')
                    db.execute(f'INSERT INTO {table} VALUES (?, ?)', ('marker-id', data))
                    db.execute('CREATE TABLE export_outbox (id TEXT)')
                    db.execute('CREATE TABLE collector_totals (records INTEGER, occurrences INTEGER)')
                    db.execute('INSERT INTO collector_totals VALUES (1, 1)')
                    db.commit()
                finally:
                    db.close()
            archive = out / 'databases.tar'
            with tarfile.open(archive, 'w') as bundle:
                for name in ('events.db', 'collector.db'):
                    bundle.add(out / name, arcname=name)
            report = dict(capture=dict(sha256=sha(archive.read_bytes())), spool_after={'files': 0},
                          final_status=dict(storage=dict(stored=1, committed_occurrences=1,
                                                        export=dict(acked_records=1, acked_occurrences=1))))
            rows = [dict(role='marker', status=403, app='dolibarr', request_id='marker-id')]
            self.assertEqual(verify_delivery(out, rows, report)['controlled_denials'], 1)
            rows[0]['request_id'] = 'wrong-marker'
            with self.assertRaises(AssertionError):
                verify_delivery(out, rows, report)


if __name__ == '__main__':
    unittest.main()
