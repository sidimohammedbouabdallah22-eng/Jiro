import copy
import unittest

from linux_cgroup_resources import interval, limits
from reference_allocation_profile import ALLOCATION, POLICY, ROLES, SERVER, assess_resources, validate
from check_reference_profile import assess_allocation
import test_reference_profile_capture as legacy
import test_reference_event_accounting as delivery_fixture


def fixture():
    profile=dict(version=2,server_sha256=SERVER,policy_sha256=POLICY,allocation=ALLOCATION,
                 lab_id='a'*32,cleanup_container='jiro-fresh-os-20261119-dolibarr-app',
                 cleanup_label='jiro-fresh-os-20261119',members={name:100+i for i,name in enumerate(sorted(ROLES))})
    members={name:dict(pid=pid,start_ticks=1,group=ALLOCATION+'/'+name) for name,pid in profile['members'].items()}
    members['sampler']=dict(pid=999,start_ticks=1,group=ALLOCATION+'/generator')
    hierarchy=[]
    for path,maximum,current,quota,cpuset in [(ALLOCATION,str(4<<30),1<<30,'400000 100000','0-3'),
            ('/jiro.slice','max',None,'max 100000','0-11'),('/',None,None,None,'0-11')]:
        hierarchy.append(dict(path=path,identity=[1,len(path)],memory_current=current,memory_events={'max':0,'oom':0,'oom_kill':0},
            controls={'cpu.max':quota,'cpuset.cpus.effective':cpuset,'memory.max':maximum}))
    samples=[]
    for i in range(300):
        raw=dict(version=1,allocation=ALLOCATION,members=copy.deepcopy(members),hierarchy=copy.deepcopy(hierarchy),
            monotonic=i,host_total_bytes=12<<30,host_available_bytes=10<<30,cpu=dict(usage_usec=i*400000),memory_events={'oom':0})
        raw['limits']=limits(raw)
        row=dict(observed_at=i,monotonic=i,sampler_pid=999,allocation_sample=raw,aggregate_cpu_percent=1,available_memory_kib=10<<20)
        if i:row['allocation_interval']=interval(samples[-1]['allocation_sample'],raw)
        samples.append(row)
    return profile,samples


class AllocationGates(unittest.TestCase):
    def test_complete_raw_capture_passes(self):
        profile,samples=fixture();result=assess_resources(samples,profile)
        self.assertTrue(result['passed'],result)
        self.assertEqual(result['maximum_60_sample_cpu_percent'],10)

    def test_host_headroom_cannot_hide_allocation_saturation(self):
        profile,samples=fixture()
        for row in samples:row['allocation_sample']['cpu']['usage_usec']*=9
        for old,new in zip(samples,samples[1:]):new['allocation_interval']=interval(old['allocation_sample'],new['allocation_sample'])
        result=assess_resources(samples,profile)
        self.assertFalse(result['passed']);self.assertEqual(result['maximum_60_sample_cpu_percent'],90)

    def test_missing_invalid_or_forged_intervals_fail(self):
        for field in ['missing','invalid','forged','sparse']:
            profile,samples=fixture()
            if field=='missing':del samples[100]['allocation_interval']
            elif field=='invalid':samples[100]['invalid_allocation_sample']='ValueError'
            elif field=='forged':samples[100]['allocation_interval']['allocation_cpu_percent']=0
            else:samples=samples[::2]
            with self.subTest(field=field):self.assertFalse(assess_resources(samples,profile)['passed'])

    def test_changed_membership_controls_and_parent_pressure_fail(self):
        for change in ['membership','quota','memory','oom','identity','clock']:
            profile,samples=fixture();raw=samples[100]['allocation_sample']
            if change=='membership':raw['members']['gateway']['group']='/outside'
            elif change=='quota':raw['hierarchy'][1]['controls']['cpu.max']='200000 100000'
            elif change=='memory':raw['hierarchy'][0]['memory_current']=(4<<30)-1
            elif change=='oom':raw['hierarchy'][0]['memory_events']['oom_kill']=1
            elif change=='identity':raw['members']['gateway']['start_ticks']=2
            else:raw['monotonic']=raw['monotonic']-10
            with self.subTest(change=change):self.assertFalse(assess_resources(samples,profile)['passed'])

    def test_missing_component_and_old_binary_are_rejected(self):
        profile,_=fixture();del profile['members']['relay_identity']
        with self.assertRaises(ValueError):validate(profile)
        profile,_=fixture();profile['server_sha256']='0'*64
        with self.assertRaises(ValueError):validate(profile)

    def capture(self):
        values=list(legacy.CaptureGates().fixture());profile,samples=fixture();screen=values[0]
        screen.update(server_sha256=SERVER,allocation_profile=profile,resource_samples=samples,
                      sampler_mode='independent-process-cgroup-v2')
        original=screen['requests'][0];rows=[original]
        for phase in screen['phases']:
            part=[]
            for app in ['dolibarr','prestashop']:
                part.extend({**original,'application':app} for _ in range(phase['seconds']))
            for _ in range(phase['seconds']//30):
                part.extend({**original,'role':role} for role in ('upload','download'))
            if phase['name']!='baseline':
                part.append({**original,'role':'attack','status':403,'security_refusal':True,
                             'peer':'127.0.0.10' if phase['name']=='separate-source' else '127.0.0.3'})
            phase['requests']=len(part);rows+=part
        for row in rows:
            if row['role']=='invoice-selection' and row is not original:row['role']='navigation'
        screen['requests']=rows
        before,after,_=delivery_fixture.fixture()
        values[1].update(before=before,after=after,sender_receiver_identical=False)
        values[3].update(owned_replica_stopped=True,original_configuration_restored=True)
        return values

    def test_independent_checker_retains_delivery_latency_and_cleanup_gates(self):
        values=self.capture();result=assess_allocation(*values)
        self.assertTrue(result['passed'],result)
        self.assertFalse(result['capacity_qualification'])
        for field in ['delivery','cleanup','restoration','coverage','ancestor','old_receipt']:
            values=self.capture()
            if field=='delivery':values[2]['storage']['ingest_timeouts']=1
            elif field=='cleanup':values[0]['files'][0]['deleted']=False
            elif field=='restoration':values[3]['owned_replica_stopped']=False
            elif field=='coverage':values[0]['requests'][1]['role']='heavy-body'
            elif field=='old_receipt':del values[1]['after']['receiver']['0']
            else:
                for row in values[0]['resource_samples']:row['allocation_sample']['hierarchy'].pop()
            with self.subTest(field=field):self.assertFalse(assess_allocation(*values)['passed'])


if __name__=='__main__':unittest.main()
