"""Verify native Compose CPU inventory against synthetic Linux cgroups."""
from pathlib import Path
import tempfile
import unittest

from compose_host_preflight import affinity_width, read_limits


class ComposeHostPreflightTests(unittest.TestCase):
    def test_cpu_affinity_lists(self):
        self.assertEqual(affinity_width('0-2,4,8-9'), 6)
        for invalid in ('', '4-2', '0-2,2-3', '2,1'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                affinity_width(invalid)

    def test_cpu_ceiling_uses_effective_affinity_and_ancestor_quota(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            proc = root / 'proc'
            process = proc / '123'
            process.mkdir(parents=True)
            (process / 'cgroup').write_text('0::/services/gateway\n')
            status = process / 'status'
            status.write_text('Cpus_allowed_list:\t4-6\n')
            cgroup = root / 'cgroup'
            gateway = cgroup / 'services' / 'gateway'
            gateway.mkdir(parents=True)
            (gateway / 'cpuset.cpus.effective').write_text('4-7\n')
            (gateway / 'cpu.max').write_text('max 100000\n')
            parent_quota = gateway.parent / 'cpu.max'
            parent_quota.write_text('250000 100000\n')
            (gateway / 'memory.max').write_text('max\n')
            (gateway.parent / 'memory.max').write_text('536870912\n')

            limits = read_limits(123, cgroup, proc)
            self.assertEqual(limits['cpus'], '4-7')
            self.assertEqual(limits['process_cpus'], '4-6')
            self.assertEqual(limits['cpu_quota'], 2.5)
            self.assertEqual(limits['cpu_ceiling'], 2.5)
            self.assertEqual(limits['memory_bytes'], 536870912)

            status.write_text('Cpus_allowed_list:\t4\n')
            self.assertEqual(read_limits(123, cgroup, proc)['cpu_ceiling'], 1)

            parent_quota.unlink()
            self.assertEqual(read_limits(123, cgroup, proc)['cpu_ceiling'], 1)
            (gateway / 'cpu.max').unlink()
            self.assertIsNone(read_limits(123, cgroup, proc)['cpu_ceiling'])
