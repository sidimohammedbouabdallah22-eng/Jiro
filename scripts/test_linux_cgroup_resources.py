import copy
from pathlib import Path
import tempfile
import unittest

from linux_cgroup_resources import capture, cpus, group_path, interval, limits, process


def sample():
    def node(path, quota, cpuset, maximum, current):
        return dict(path=path, identity=[1,len(path)], memory_current=current, memory_events={'oom_kill':0},
                    controls={'cpu.max':quota,'cpuset.cpus.effective':cpuset,'memory.max':maximum})
    return dict(allocation='/parent/work', monotonic=1,
                hierarchy=[node('/parent/work','400000 100000','0-3','4096',1024),
                           node('/parent','150000 100000','0-7','8192',8000),
                           node('/',None,'0-11',None,None)],
                host_total_bytes=12000,host_available_bytes=9000,
                members={'gateway':dict(pid=12,start_ticks=1,group='/parent/work/gateway')},
                cpu=dict(usage_usec=100,nr_throttled=1,throttled_usec=2),
                memory_events=dict(max=0,oom=0,oom_kill=0))


class Accounting(unittest.TestCase):
    def test_tighter_fractional_parent_and_sibling_memory_pressure(self):
        result=limits(sample())
        self.assertEqual((result['cpu_numerator'],result['cpu_denominator']),(3,2))
        self.assertEqual(result['memory_limit_bytes'],4096)
        self.assertEqual(result['available_memory_bytes'],192)

    def test_cpuset_intersection_and_host_memory_bound(self):
        value=sample();value['hierarchy'][1]['controls']['cpu.max']='max 100000'
        value['hierarchy'][1]['controls']['cpuset.cpus.effective']='2-7'
        value['host_available_bytes']=100
        self.assertEqual(limits(value)['cpu_numerator'],2)
        self.assertEqual(limits(value)['available_memory_bytes'],100)

    def test_over_limit_memory_is_zero_headroom(self):
        value=sample();value['hierarchy'][1]['memory_current']=9000
        self.assertEqual(limits(value)['available_memory_bytes'],0)

    def test_cpu_and_events_use_allocation_denominator(self):
        before=sample();after=copy.deepcopy(before);after['monotonic']=3
        after['cpu']['usage_usec']+=1500000
        after['memory_events']['oom_kill']=1
        result=interval(before,after)
        self.assertEqual(result['allocation_cpu_percent'],50)
        self.assertEqual(result['memory_events_delta']['oom_kill'],1)

    def test_resets_changes_and_clock_reversal_are_invalid(self):
        for mutate in [lambda s:s.update(monotonic=0),
                       lambda s:s['cpu'].update(usage_usec=0),
                       lambda s:s['members']['gateway'].update(start_ticks=2),
                       lambda s:s['members']['gateway'].update(group='/elsewhere'),
                       lambda s:s['hierarchy'][0].update(identity=[1,999]),
                       lambda s:s['hierarchy'][1]['controls'].update({'cpu.max':'100000 100000'}),
                       lambda s:s['memory_events'].update(oom=-1)]:
            with self.subTest(change=mutate):
                before=sample();after=copy.deepcopy(before);after['monotonic']=2;mutate(after)
                with self.assertRaises(ValueError):interval(before,after)

    def test_parent_oom_is_preserved_even_with_no_leaf_oom(self):
        before=sample();after=copy.deepcopy(before);after['monotonic']=2
        after['hierarchy'][1]['memory_events']['oom_kill']=1
        self.assertEqual(interval(before,after)['ancestor_memory_events_delta']['/parent']['oom_kill'],1)

    def test_invalid_cpuset_and_paths(self):
        for value in ('','4-1','0-999999999','-1','1,,2','1-2-3'):
            with self.subTest(value=value),self.assertRaises(ValueError):cpus(value)
        for value in ('relative','/a/../b','//a','/a/','/a//b'):
            with self.subTest(value=value),self.assertRaises(ValueError):group_path(value)

    def test_missing_parent_usage_or_zero_period_fails(self):
        value=sample();value['hierarchy'][1]['memory_current']=None
        with self.assertRaises(ValueError):limits(value)
        value=sample();value['hierarchy'][0]['controls']['cpu.max']='max 0'
        with self.assertRaises(ValueError):limits(value)

    def test_membership_prefix_and_process_name_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc=Path(tmp);pid=proc/'12';pid.mkdir()
            (pid/'stat').write_text('12 (a tricky ) name) '+' '.join(['S']+['0']*18+['123']+['0']*4))
            (pid/'cgroup').write_text('0::/parent/work/gateway\n')
            self.assertEqual(process(12,'/parent/work',proc)['start_ticks'],123)
            (pid/'cgroup').write_text('0::/parent/work-escape/gateway\n')
            with self.assertRaises(ValueError):process(12,'/parent/work',proc)

    def test_namespaced_mount_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc=Path(tmp);(proc/'self').mkdir()
            (proc/'self/mountinfo').write_text('1 2 0:3 /hidden /sys/fs/cgroup rw - cgroup2 cgroup rw\n')
            with self.assertRaises(ValueError):capture('/parent/work',{'gateway':12},proc=proc)


if __name__=='__main__':unittest.main()
