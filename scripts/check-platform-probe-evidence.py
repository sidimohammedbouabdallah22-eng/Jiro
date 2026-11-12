"""Verify bounded diagnostic evidence without promoting it to qualification."""
import argparse
import copy
import hashlib
import json
import math
from pathlib import Path
import re


SOURCES={'scripts/diagnose-owned-vm.py','scripts/owned_vm_watch.py','scripts/m4_platform_probe_guest.py',
         'tools/ui-check/offline-browser-probe.cjs'}


def claims(report):
    assert report['qualification_performed'] is False and report['platform_stability_qualified'] is False
    assert report['sources_unchanged'] is True and report['original_cpus_restored'] is True
    assert report['cleanup']['vm_powered_off'] is True and not report.get('cleanup_error')
    assert type(report['completed']) is bool
    assert report['requested_cpus'] in [1,2] and report['original_cpus'] in [1,2]
    if not report['completed']:
        assert report['failure_type']
    elif report['expected_failed_shutdown']:
        assert report['cleanup']['forced_poweroff'] is True
    else:
        assert report['cleanup']['forced_poweroff'] is False


def check(path):
    report=json.loads(path.read_text());out=path.parent;claims(report)
    assert set(report['sources'])==SOURCES
    for name,expected in report['sources'].items():
        assert hashlib.sha256((out/'source'/Path(name).name).read_bytes()).hexdigest()==expected
    before=json.loads((out/'vm-before.private.json').read_text())
    assert before['VMState']=='poweroff' and int(before['cpus'])==report['original_cpus']
    assert int(before['memory'])==4096
    assert json.loads((out/'vm-cleanup.json').read_text())==report['cleanup']
    serial=(out/'serial.private.log').read_bytes()
    assert (b'Kernel panic - not syncing:' in serial)==report['cleanup']['serial_kernel_panic']
    log=(out/'virtualbox.private.log').read_text(errors='replace')
    cpus=re.search(r'NumCPUs\s+<integer>\s*=\s*0x[0-9a-f]+\s+\((\d+)\)',log)
    assert cpus and int(cpus[1])==report['requested_cpus']
    backend='windows-hypervisor-platform' if 'NEM: NEMR3Init: Snail execution mode is active!' in log else 'unclassified'
    assert math.isfinite(report['seconds']) and report['seconds']>0
    if report['completed'] and not report['boot_only']:
        lines=[json.loads(line) for line in (out/'guest.private.log').read_text().splitlines() if line.startswith('{')]
        native=lines[-1]['result'];assert native==report['probe']
        assert native['waf_stopped'] is True and native['running_containers']==0
        assert native['platform_stability_qualified'] is False and native['cpus']==report['requested_cpus']
        assert lines[0]['preconditions']['waf_stopped'] and lines[0]['preconditions']['running_containers']==0
        assert native['cpu']['seconds']>=1 and native['cpu']['iterations']>0
        if 'browser' in native:
            count=native['browser']['completed'];assert 1<=count<=30
            assert [line['browser_iteration'] for line in lines if 'browser_iteration' in line]==list(range(1,count+1))
            assert native['browser']['network_attempts']==0
            assert re.fullmatch(r'[a-f0-9]{64}',native['browser']['executable_sha256'])
    mutations=[lambda r:r.update(qualification_performed=True),lambda r:r.update(platform_stability_qualified=True),
        lambda r:r.update(original_cpus_restored=False),lambda r:r.update(sources_unchanged=False),
        lambda r:r['cleanup'].update(vm_powered_off=False)]
    for mutate in mutations:
        changed=copy.deepcopy(report);mutate(changed)
        try:claims(changed)
        except AssertionError:continue
        raise AssertionError('invalid diagnostic promotion or cleanup accepted')
    return dict(evidence_valid=True,qualification_performed=False,platform_stability_qualified=False,
        workload_completed=report['completed'],backend=backend,requested_cpus=report['requested_cpus'],
        forced_poweroff=report['cleanup']['forced_poweroff'],original_cpus_restored=True,
        negative_claims_rejected=len(mutations),checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())


if __name__=='__main__':
    if not __debug__:raise RuntimeError('verification requires assertions')
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('report',type=Path);args=parser.parse_args()
    result=check(args.report);(args.report.parent/'verification.json').write_text(json.dumps(result,indent=2)+'\n')
    (args.report.parent/'source/check-platform-probe-evidence.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps(result,indent=2))
