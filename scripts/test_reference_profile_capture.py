import unittest

from check_reference_profile import assess
from m4_reference_profile_guest import SERVER,POLICY


class CaptureGates(unittest.TestCase):
    def fixture(self):
        def row(role='navigation',peer='127.0.0.3'):
            return dict(role=role,peer=peer,application='dolibarr',valid=True,
                observed_at=150,status=403 if role=='attack' else 200,security_refusal=role=='attack')
        rows=[row('invoice-selection')];phases=[]
        for name,seconds,uploads in [('baseline',60,2),('separate-source',120,4),('shared-source',120,4)]:
            part=[row(),row()]+[row(role) for _ in range(uploads) for role in ['upload','download']]
            if name!='baseline':part+=[row('attack','127.0.0.10' if name=='separate-source' else '127.0.0.3')]
            phases.append(dict(name=name,seconds=seconds,requests=len(part),passed=True,
                navigation_p95_ms=100,upload_workflow_p95_ms=200))
            rows+=part
        screen=dict(screen_passed=True,server_sha256=SERVER,policy_sha256=POLICY,phases=phases,
            requests=rows,resource_samples=[dict(observed_at=i,aggregate_cpu_percent=10,
                available_memory_kib=1024*1024) for i in range(300)],
            files=[dict(passed=True,deleted=True) for _ in range(10)],cleanup_passed=True,
            policy_unchanged=True,native_controls=dict(cpu_max='250000 100000',gomaxprocs=['3']))
        accounting=dict(event_accounting_exact=True,expected={'dolibarr:403':2},actual={'dolibarr:403':2},
            sender_receiver_identical=True,event_db=dict(quick_check='ok'),collector_db=dict(quick_check='ok'))
        drained=dict(summary=dict(event_persistence_errors=0),storage=dict(queue_dropped=0,
            write_failed=0,ingest_timeouts=0,pending_writes=0,export=dict(pending_records=0)))
        rollback=dict(passed=True,cpus=1,status=dict(healthy=True,heartbeat_sent=True))
        return screen,accounting,drained,rollback

    def test_complete_capture_passes_only_as_a_lab_screen(self):
        result=assess(*self.fixture())
        self.assertTrue(result['passed'])
        self.assertFalse(result['capacity_qualification'])
        self.assertFalse(result['business_pilot_started'])

    def test_exact_final_delivery_cannot_hide_an_ack_timeout(self):
        values=self.fixture();values[2]['storage']['ingest_timeouts']=1
        result=assess(*values)
        self.assertTrue(result['gates']['exact_events'])
        self.assertFalse(result['gates']['no_ack_or_write_failures'])
        self.assertFalse(result['passed'])

    def test_sparse_sampling_cannot_establish_headroom(self):
        values=self.fixture();values[0]['resource_samples']=values[0]['resource_samples'][::2]
        result=assess(*values)
        self.assertFalse(result['gates']['resource_coverage'])
        self.assertFalse(result['passed'])

    def test_application_refusal_cannot_prove_waf_attack_blocking(self):
        values=self.fixture()
        for row in values[0]['requests']:
            if row['role']=='attack':row['security_refusal']=False
        result=assess(*values)
        self.assertFalse(result['gates']['gateway_attack_refusals'])
        self.assertFalse(result['passed'])

    def test_successful_http_statuses_do_not_waive_latency_or_cleanup(self):
        for field in ['latency','cleanup','restoration']:
            values=self.fixture()
            if field=='latency':values[0]['phases'][1]['navigation_p95_ms']=2001
            elif field=='cleanup':values[0]['files'][0]['deleted']=False
            else:values[3]['cpus']=4
            self.assertFalse(assess(*values)['passed'])


if __name__=='__main__':unittest.main()
