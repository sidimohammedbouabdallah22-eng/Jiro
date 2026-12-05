"""Check modeled-user coverage and loss-aware latency qualification."""
from collections import Counter
import unittest

from business_user_load import schedule, summary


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


if __name__ == '__main__':
    unittest.main()
