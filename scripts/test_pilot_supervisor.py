"""Supervisor faults, delivery progress and independent durable alert identity."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import pilot
import pilot_alerts as alerts
import pilot_supervisor as supervisor


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.target = self.root / 'watchdog.db'
        self.target_config = dict(deployment='primary')
        alerts.initialize(self.target, self.target_config)
        self.config = dict(schema=1, deployment='supervisor', watchdog_database=str(self.target),
            watchdog_config_sha256=pilot.digest(self.target_config), webhook_url='http://localhost:1234/alerts',
            webhook_token_file=str(self.root / 'token'))
        self.state = self.root / 'supervisor.db'
        alerts.initialize(self.state, self.config)
        self.now = time.time()
        self.poll(self.now)

    def tearDown(self):
        self.temp.cleanup()

    def poll(self, now):
        with closing(sqlite3.connect(self.target)) as db, db:
            db.execute('UPDATE meta SET last_poll=?', (now,))

    def record(self, now):
        with closing(sqlite3.connect(self.state)) as db:
            return alerts.record(db, self.config, now, supervisor.observe)

    def events(self):
        with closing(sqlite3.connect(self.state)) as db:
            return [json.loads(row[0]) for row in db.execute('SELECT payload FROM outbox ORDER BY seq')]

    def test_stopped_watchdog_and_recovery_are_durable(self):
        self.assertIsNone(self.record(self.now))
        self.assertEqual(self.record(self.now + 181)['reason'], 'watchdog_missing')
        self.record(self.now + 182)
        self.poll(self.now + 183)
        self.assertIsNone(self.record(self.now + 183))
        self.assertEqual([row['event'] for row in self.events()], ['firing', 'resolved'])

    def test_historical_payload_does_not_fake_a_delivery_stall(self):
        with closing(sqlite3.connect(self.target)) as db, db:
            alerts.enqueue(db, self.target_config, 'firing', dict(reason='sample_failed', checks=[]), self.now - 86400)
        self.assertIsNone(self.record(self.now))
        self.poll(self.now + 181)
        self.assertEqual(self.record(self.now + 181)['reason'], 'watchdog_delivery_stalled')
        self.assertNotIn('sample_failed', json.dumps(self.events()))

    def test_actual_delivery_progress_resets_stall_deadline(self):
        with closing(sqlite3.connect(self.target)) as db, db:
            for _ in range(2):
                alerts.enqueue(db, self.target_config, 'firing', dict(reason='sample_failed', checks=[]), self.now)
        self.assertIsNone(self.record(self.now))
        with closing(sqlite3.connect(self.target)) as db, db:
            db.execute('UPDATE outbox SET acked=1 WHERE seq=1')
        self.poll(self.now + 170)
        self.assertIsNone(self.record(self.now + 170))
        self.poll(self.now + 200)
        self.assertIsNone(self.record(self.now + 200))

    def test_missing_database_is_reported_without_creation(self):
        self.target.unlink()
        self.assertEqual(self.record(self.now)['reason'], 'watchdog_state_unavailable')
        self.assertFalse(self.target.exists())

    def test_mismatched_configuration_and_future_time_reject(self):
        self.config['watchdog_config_sha256'] = '0' * 64
        with closing(sqlite3.connect(self.state)) as db, db:
            db.execute('UPDATE meta SET config=?', (pilot.digest(self.config),))
        self.assertEqual(self.record(self.now)['reason'], 'watchdog_state_invalid')
        self.config['watchdog_config_sha256'] = pilot.digest(self.target_config)
        with closing(sqlite3.connect(self.state)) as db, db:
            db.execute('UPDATE meta SET config=?', (pilot.digest(self.config),))
        self.poll(self.now + 1)
        self.assertEqual(self.record(self.now)['reason'], 'watchdog_state_invalid')

    def test_observation_preserves_primary_database_bytes(self):
        before = hashlib.sha256(self.target.read_bytes()).hexdigest()
        self.record(self.now + 181)
        self.assertEqual(before, hashlib.sha256(self.target.read_bytes()).hexdigest())

    def test_concurrent_primary_poll_after_observation_start_is_valid(self):
        self.poll(self.now + 1)
        with patch('time.time', return_value=self.now + 2):
            self.assertIsNone(self.record(self.now))

    def test_independent_outbox_retries_same_identity(self):
        self.poll(self.now - 181)
        with patch.object(alerts, 'deliver_one', return_value=False):
            self.assertEqual(alerts.run(self.state, self.config, supervisor.observe)['pending'], 1)
        identity = self.events()[0]['event_id']
        with patch.object(alerts, 'deliver_one', return_value=True):
            self.assertEqual(alerts.run(self.state, self.config, supervisor.observe)['pending'], 0)
        self.assertEqual(self.events()[0]['event_id'], identity)


if __name__ == '__main__':
    unittest.main()
