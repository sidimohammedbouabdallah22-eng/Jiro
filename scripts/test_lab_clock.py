"""Clock disagreement must prevent a resource qualification from starting."""
import json
import unittest

import lab_clock


class LabClockTests(unittest.TestCase):
    def samples(self):
        return [dict(host_before=30*i, host_after=30*i+.1,
                     guest=dict(monotonic=100+30*i, raw=1000+30*i, wall=2000+30*i, clocksource='tsc'))
                for i in range(3)]

    def test_stable_clocks_allow_normal_ntp_slew_and_rpc_uncertainty(self):
        samples = self.samples()
        for i, sample in enumerate(samples):
            sample['guest']['monotonic'] += .015*i
            sample['guest']['wall'] += .015*i
        self.assertTrue(lab_clock.assess(samples)['passed'])

    def test_slow_adjusted_clock_rejects_even_when_raw_tracks_host(self):
        samples = self.samples()
        for i, sample in enumerate(samples):
            sample['guest']['monotonic'] -= 2.5*i
        self.assertFalse(lab_clock.assess(samples)['passed'])

    def test_wall_jump_and_raw_clock_skew_also_reject(self):
        for name in ['wall', 'raw']:
            samples = self.samples()
            samples[-1]['guest'][name] += 4
            self.assertFalse(lab_clock.assess(samples)['passed'])

    def test_invalid_time_or_slow_observation_cannot_widen_bounds(self):
        for value in [float('nan'), float('inf')]:
            samples = self.samples()
            samples[0]['guest']['raw'] = value
            with self.assertRaises(ValueError):
                lab_clock.assess(samples)
        samples = self.samples()
        samples[0]['host_after'] = 10
        with self.assertRaises(ValueError):
            lab_clock.assess(samples)

    def test_clocksource_change_and_short_window_reject(self):
        samples = self.samples()
        samples[-1]['guest']['clocksource'] = 'other'
        with self.assertRaises(ValueError):
            lab_clock.assess(samples)
        samples = self.samples()
        samples[1]['host_before'] = samples[1]['host_after'] = 20
        with self.assertRaises(ValueError):
            lab_clock.assess(samples)

    def test_observer_records_real_brackets_and_waits_twice(self):
        values = iter([0, .1, 30, 30.1, 60, 60.1])
        guests = iter([json.dumps(sample['guest']) for sample in self.samples()])
        sleeps = []
        result = lab_clock.observe(lambda command:next(guests), sleeps.append, lambda:next(values))
        self.assertTrue(result['passed'])
        self.assertEqual(sleeps, [30, 30])
        self.assertEqual(result['samples'], self.samples())


if __name__ == '__main__':
    unittest.main()
