import unittest

from reference_resource_sampler import cpu_percent


class CpuIntervals(unittest.TestCase):
    def test_idle_busy_and_mixed_intervals(self):
        before=[0]*8
        self.assertEqual(cpu_percent(before,[0,0,0,100,0,0,0,0]),0)
        self.assertEqual(cpu_percent(before,[100,0,0,0,0,0,0,0]),100)
        self.assertAlmostEqual(cpu_percent(before,[15,0,0,85,0,0,0,0]),15)

    def test_reset_or_nonadvancing_counters_are_not_headroom_evidence(self):
        self.assertIsNone(cpu_percent([10]*8,[10]*8))
        self.assertIsNone(cpu_percent([10]*8,[0]*8))
        self.assertIsNone(cpu_percent([0]*8,[-10,0,0,100,0,0,0,0]))


if __name__=='__main__':unittest.main()
