"""Check retained profile evidence without promoting a lab screen to capacity approval."""
import argparse
from collections import Counter
import json
from pathlib import Path

from m4_reference_profile_guest import POLICY, SERVER


def _assess(screen, accounting, drained, rollback, allocation_mode=False):
    phases=screen['phases'];rows=screen['requests'];samples=screen['resource_samples']
    gaps=[b['observed_at']-a['observed_at'] for a,b in zip(samples,samples[1:])]
    cpu=[v['aggregate_cpu_percent'] for v in samples if 'aggregate_cpu_percent' in v]
    windows=[sum(cpu[i:i+60])/60 for i in range(len(cpu)-59)]
    attacks=[r for r in rows if r['role']=='attack']
    storage=drained['storage']
    expected=Counter(r['application']+':'+str(r['status']) for r in rows if r.get('security_refusal') is True)
    gates=dict(
        native_screen=screen['screen_passed'] is True,
        pinned_subject=screen['server_sha256']==SERVER and screen['policy_sha256']==POLICY,
        full_sequence=[p['name'] for p in phases]==['baseline','separate-source','shared-source']
            and [p['seconds'] for p in phases]==[60,120,120],
        responsiveness=len(phases)==3 and all(p['passed'] and p['navigation_p95_ms']<=2000
            and p['upload_workflow_p95_ms']<=10000 for p in phases),
        request_coverage=len(rows)==1+sum(p['requests'] for p in phases),
        valid_responses=all(r['valid'] for r in rows),
        gateway_attack_refusals=bool(attacks) and all(r['security_refusal'] for r in attacks),
        checksum_uploads=len(screen['files'])==10 and all(f['passed'] for f in screen['files']),
        cleanup=screen['cleanup_passed'] and all(f['deleted'] for f in screen['files']),
        policy_unchanged=screen['policy_unchanged'],
        native_controls=screen['native_controls']==dict(cpu_max='250000 100000',gomaxprocs=['3']),
        resource_coverage=bool(gaps) and len(samples)>=240 and 0<min(gaps)<=max(gaps)<=5
            and samples[-1]['observed_at']-samples[0]['observed_at']>=295
            and samples[-1]['observed_at']>=max(r['observed_at'] for r in rows)-5,
        measured_headroom=bool(windows) and max(windows)<=80
            and bool(samples) and min(s['available_memory_kib'] for s in samples)>=256*1024,
        exact_events=accounting['event_accounting_exact'] and accounting['expected']==accounting['actual']==dict(expected),
        identical_delivery=accounting['sender_receiver_identical'],
        event_database_integrity=all(accounting[k]['quick_check']=='ok' for k in ['event_db','collector_db']),
        no_ack_or_write_failures=drained['summary']['event_persistence_errors']==0
            and all(storage[k]==0 for k in ['queue_dropped','write_failed','ingest_timeouts']),
        drained=storage['pending_writes']==0 and storage['export']['pending_records']==0,
        restored=(not allocation_mode and rollback['passed'] and rollback['cpus']==1
            and rollback['status']['healthy'] and rollback['status']['heartbeat_sent']))
    if allocation_mode:
        from reference_allocation_profile import ALLOCATION, SERVER as current_server, assess_resources
        from linux_cgroup_resources import limits
        from reference_event_accounting import assess_delivery
        resources=assess_resources(samples,screen['allocation_profile'])
        gates['pinned_subject']=screen['server_sha256']==current_server and screen['policy_sha256']==POLICY
        gates['resource_coverage'] &= resources['gates']['coverage'] and resources['gates']['complete_samples']
        gates['measured_headroom']=resources['passed']
        gates['allocation_mode']=screen['sampler_mode']=='independent-process-cgroup-v2'
        gates['complete_hierarchy']=all(
            row['allocation_sample']['version']==1
            and [node['path'] for node in row['allocation_sample']['hierarchy']]==[ALLOCATION,'/jiro.slice','/']
            and row['allocation_sample']['limits']==limits(row['allocation_sample']) for row in samples)
        gates['restored']=(rollback['passed'] and rollback['owned_replica_stopped']
            and rollback['original_configuration_restored'] and rollback['status']['healthy']
            and rollback['status']['heartbeat_sent'])
        delivery=assess_delivery(accounting['before'],accounting['after'],rows)
        gates['exact_events']=delivery['gates']['exact_events']
        gates['identical_delivery']=delivery['gates']['new_sender_receiver_identical']
        gates['retention_aware_delivery']=delivery['passed']
    offset=1
    for phase in phases:
        part=rows[offset:offset+phase['requests']];offset+=phase['requests']
        if allocation_mode:
            navigation=Counter(r['application'] for r in part if r['role']=='navigation')
            gates[phase['name']+'_workflows']=(navigation==dict(dolibarr=phase['seconds'],prestashop=phase['seconds'])
                and sum(r['role']=='upload' for r in part)==phase['seconds']//30
                and sum(r['role']=='download' for r in part)==phase['seconds']//30)
        if phase['name']!='baseline':
            hostile=[r for r in part if r['role'] in ('attack','heavy-body')]
            peer='127.0.0.10' if phase['name']=='separate-source' else '127.0.0.3'
            gates[phase['name']+'_sources']=bool(hostile) and {r['peer'] for r in hostile}=={peer}
    return dict(passed=all(gates.values()),gates=gates,scope='lab',screen_only=True,
        capacity_qualification=False,business_pilot_started=False)


def assess(screen, accounting, drained, rollback):
    return _assess(screen,accounting,drained,rollback)


def assess_allocation(screen, accounting, drained, rollback):
    return _assess(screen,accounting,drained,rollback,allocation_mode=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--directory',type=Path,required=True)
    parser.add_argument('--allocation-mode',action='store_true')
    args=parser.parse_args()
    def read(name):return json.loads((args.directory/name).read_text())
    try:
        check=assess_allocation if args.allocation_mode else assess
        result=check(read('screen.json'),read('event-accounting.json'),
            read('drained-status.json'),read('allocation-restored.json'))
    except (OSError,ValueError,KeyError,TypeError,IndexError):
        result=dict(passed=False,error='missing_or_invalid_capture',capacity_qualification=False)
    print(json.dumps(result,indent=2))
    raise SystemExit(0 if result['passed'] else 1)
