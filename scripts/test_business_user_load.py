"""Check modeled-user coverage and loss-aware latency qualification."""
from collections import Counter
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from business_user_load import business_writes, schedule, summary


class BusinessUserLoadTests(unittest.TestCase):
    def test_target_is_repeatable_and_reaches_every_user(self):
        plan = schedule(100, 50, 60)
        self.assertEqual(plan, schedule(100, 50, 60))
        self.assertEqual(len({(app, user) for _, app, user, _ in plan}), 150)
        counts = Counter(app for _, app, _, _ in plan)
        self.assertTrue(all(270 <= count <= 330 for count in counts.values()))
        self.assertTrue(all(0 < offset < 60 for offset, _, _, _ in plan))

    def test_fast_survivors_do_not_hide_unserved_users(self):
        action = dict(app='dolibarr', valid=True, code=200, scheduled_ms=50, start_delay_ms=1)
        replay = dict(offered={'dolibarr': 100}, skipped={'dolibarr': 2}, rows=[action] * 98)
        result = summary(replay)['dolibarr']
        self.assertEqual(result['p95_ms'], 50)
        self.assertFalse(result['passed'])
        replay['skipped']['dolibarr'] = 0
        replay['rows'] += [action] * 2
        self.assertTrue(summary(replay)['dolibarr']['passed'])

    def test_customer_note_is_restored_after_a_readback_failure(self):
        note = 'original note'
        hide_update = True
        write_bodies = []

        def send(app, label, method, path, body=None, headers=None):
            nonlocal note
            self.assertEqual((app, path), ('dolibarr', '/api/index.php/thirdparties/28'))
            if method == 'PUT':
                write_bodies.append(body)
                note = json.loads(body)['note_public']
            observed = 'unexpected' if hide_update and note != 'original note' else note
            return 200, json.dumps(dict(id=28, note_public=observed)).encode()

        with tempfile.TemporaryDirectory() as output:
            lab = SimpleNamespace(business_customer=28, browser_fixture={'apiKey': 'mock'},
                                  tag='test', timing=SimpleNamespace(), out=Path(output), send=send)
            stop = SimpleNamespace(wait=lambda delay: False)
            errors = []
            business_writes(lab, stop, 'unexpected', 60, errors)
            result = json.loads((lab.out/'unexpected-writes.json').read_bytes())
            self.assertTrue(result['restored'])
            self.assertEqual(result['writes'], [])
            self.assertEqual(errors, ['AssertionError'])
            self.assertEqual(note, 'original note')
            self.assertEqual(len(write_bodies), 2)
            self.assertIn('Société Érable'.encode('utf-8'), write_bodies[0])


if __name__ == '__main__':
    unittest.main()
