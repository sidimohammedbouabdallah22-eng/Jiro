"""Bounded virtual-uplink loss and recovery on the UUID-pinned Windows reference."""
import argparse
import json
import re
from pathlib import Path
import subprocess
import sys
import time

import reference_host_monitor as monitor


def nat_snapshot():
    state=monitor.virtual_machine()
    if state!='running':
        raise RuntimeError('NAT recovery requires the running owned VM')
    result=monitor.command([monitor.VBOX,'showvminfo',monitor.VM_UUID,'--machinereadable'])
    if result.returncode:
        raise RuntimeError('Owned NAT configuration unavailable')
    values=dict(re.findall(r'^([^=]+)="([^"]*)"$',result.stdout,re.M))
    rules={key:value for key,value in values.items() if key.startswith('Forwarding(')}
    expected={'Forwarding(0)':'ssh,tcp,127.0.0.1,31051,,22'}
    # VirtualBox may omit inactive NAT forwarding details for a detached adapter.
    if values.get('UUID')!=monitor.VM_UUID or (rules and rules!=expected) or (values.get('nic1')=='nat' and rules!=expected):
        raise RuntimeError('NAT identity or forwarding differs from the qualified reference')
    if values.get('nic1') not in ('nat','null'):
        raise RuntimeError('Unexpected adapter mode; do not overwrite it')
    return dict(mode=values['nic1'],cable=values.get('cableconnected1'),forwarding=rules)


def restore_nat_backend():
    before=nat_snapshot()
    if before['mode']=='null':
        result=monitor.command([monitor.VBOX,'controlvm',monitor.VM_UUID,'nic1','nat'],timeout=30)
        if result.returncode:
            raise RuntimeError('Owned NAT backend attachment failed')
    restore_link()
    after=nat_snapshot()
    if after['mode']!='nat' or after['cable']!='on':
        raise RuntimeError('Owned NAT backend restoration was not observed')


def save(directory, name, value):
    path=directory/name
    temporary=path.with_name(path.name+'.next')
    temporary.write_text(json.dumps(value,indent=2)+'\n')
    temporary.replace(path)


def restore_link():
    state=monitor.virtual_machine()
    if state in ('running','paused'):
        command=[monitor.VBOX,'controlvm',monitor.VM_UUID,'setlinkstate1','on']
    elif state in ('poweroff','aborted'):
        command=[monitor.VBOX,'modifyvm',monitor.VM_UUID,'--cableconnected1','on']
    else:
        raise RuntimeError('Owned VM is not ready for link restoration')
    result=monitor.command(command,timeout=30)
    if result.returncode:
        raise RuntimeError('Owned virtual link restoration failed')


def host_status():
    path=monitor.DIRECTORY/'host-status.json'
    if path.stat().st_size>16384:
        raise ValueError('Unexpected host status size')
    return json.loads(path.read_text())


def guard(directory, seconds, fault):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if (directory/'parent-restored.json').exists():
            return
        time.sleep(1)
    began=time.time()
    try:
        (restore_nat_backend if fault=='nat-backend' else restore_link)()
    except Exception as error:
        save(directory,'safety-restored.json',dict(passed=False,began=began,observed_at=time.time(),error=str(error)))
        raise
    save(directory,'safety-restored.json',dict(passed=True,began=began,observed_at=time.time(),vm_uuid=monitor.VM_UUID))


def recovered(baseline, status, restored_at, now):
    guest=status.get('guest',{})
    return (status.get('healthy') is True and status.get('heartbeat_sent') is True
        and status.get('vm_running') is True
        and restored_at<=status.get('observed_at',0)<=now
        and now-status.get('observed_at',0)<=120
        and guest.get('boot_id')==baseline.get('guest',{}).get('boot_id')
        and guest.get('boot_id') is not None
        and guest.get('last_sample_at',0)>=restored_at
        and set(guest.get('watchdog_polls',{}))=={'alerts','supervisor'}
        and all(value>=restored_at for value in guest['watchdog_polls'].values()))


def qualify(directory, fault='cable'):
    directory.mkdir(exist_ok=False)
    baseline=host_status()
    if not baseline['healthy'] or not baseline['heartbeat_sent'] or time.time()-baseline['observed_at']>120:
        raise RuntimeError('Fresh healthy heartbeat baseline required')
    if monitor.virtual_machine()!='running':
        raise RuntimeError('Owned reference VM must be running')
    save(directory,'before.json',baseline)
    snapshot=nat_snapshot()
    if snapshot['mode']!='nat' or snapshot['cable']!='on':
        raise RuntimeError('Connected reference NAT adapter required before the fault')
    save(directory,'nat-before.json',snapshot)
    save(directory,'armed.json',dict(vm_uuid=monitor.VM_UUID,adapter=1,fault=fault,observed_at=time.time()))
    safety=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'--output',str(directory),'--restore-after','120'],
        stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW)
    began=time.time()
    failed_samples=[]
    try:
        arguments=['nic1','null'] if fault=='nat-backend' else ['setlinkstate1','off']
        result=monitor.command([monitor.VBOX,'controlvm',monitor.VM_UUID,*arguments],timeout=30)
        if result.returncode:
            raise RuntimeError('Owned virtual link fault failed')
        save(directory,'status.json',dict(phase='virtual_uplink_off',began=began,safety_pid=safety.pid))
        deadline=time.monotonic()+160
        while not (directory/'safety-restored.json').exists():
            status=host_status()
            if status['observed_at']>=began and not status['healthy'] and not status['heartbeat_sent']:
                if not failed_samples or failed_samples[-1]['observed_at']!=status['observed_at']:
                    failed_samples.append(status)
                    save(directory,'failure-samples.json',failed_samples)
            if time.monotonic()>deadline:
                raise RuntimeError('Independent link restoration deadline')
            time.sleep(2)
        restored=json.loads((directory/'safety-restored.json').read_text())
        if not restored['passed'] or not failed_samples:
            raise RuntimeError('Missing observed failure or independent recovery')
        save(directory,'status.json',dict(phase='waiting_for_healthy_heartbeat',link_restored_at=restored['observed_at']))
        deadline=time.monotonic()+240
        while True:
            after=host_status()
            save(directory,'latest-recovery-status.json',after)
            if recovered(baseline,after,restored['observed_at'],time.time()):
                break
            if time.monotonic()>deadline:
                raise RuntimeError('Healthy heartbeat recovery deadline')
            time.sleep(2)
        passed_record=dict(passed=True,scope='owned VM virtual uplink loss with PC connectivity available',
            vm_uuid=monitor.VM_UUID,adapter=1,fault=fault,before=baseline,failure_samples=failed_samples,after=after,
            nat_after=nat_snapshot(),
            independent_restorer_passed=True,elapsed_seconds=round(time.time()-began,1),
            physical_pc_network_outage_tested=False,business_pilot_started=False)
    finally:
        (restore_nat_backend if fault=='nat-backend' else restore_link)()
        save(directory,'parent-restored.json',dict(passed=True,observed_at=time.time()))
        safety.wait(timeout=10)
    save(directory,'result.json',passed_record)
    save(directory,'status.json',dict(phase='passed',observed_at=time.time()))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--restore-after',type=int)
    parser.add_argument('--fault',choices=['cable','nat-backend'],default='cable')
    args=parser.parse_args()
    directory=args.output.resolve()
    if not directory.is_relative_to((monitor.REPOSITORY/'artifacts').resolve()):
        raise ValueError('Qualification output must stay inside repository artifacts')
    if args.restore_after is not None:
        if not 1<=args.restore_after<=120:
            raise ValueError('Invalid link-restoration delay')
        armed=json.loads((directory/'armed.json').read_text())
        if armed['vm_uuid']!=monitor.VM_UUID or armed['adapter']!=1:
            raise ValueError('Unexpected armed reference')
        if armed.get('fault','cable') not in ('cable','nat-backend'):
            raise ValueError('Unexpected armed fault mode')
        guard(directory,args.restore_after,armed.get('fault','cable'))
    else:
        try:
            qualify(directory,args.fault)
        except Exception as error:
            if directory.is_dir():
                save(directory,'status.json',dict(phase='failed',observed_at=time.time(),error=str(error)))
            raise
