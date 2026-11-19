"""Passively qualify an operator's physical uplink outage. Never change networking."""
import argparse
import importlib.util
import json
from pathlib import Path
import time
import uuid

import reference_host_monitor as monitor

spec=importlib.util.spec_from_file_location('host_recovery',Path(__file__).with_name('verify-reference-host-recovery.py'))
recovery=importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)


def adapter_status(identity):
    result=monitor.command(['powershell.exe','-NoProfile','-Command',
        'Get-NetAdapter -Physical | Select-Object InterfaceGuid,Status | ConvertTo-Json -Compress'],timeout=15)
    if result.returncode:
        raise RuntimeError('Physical adapter observation failed')
    rows=json.loads(result.stdout)
    if isinstance(rows,dict):rows=[rows]
    matches=[r for r in rows if uuid.UUID(r['InterfaceGuid'].strip('{}'))==identity]
    if len(matches)!=1:
        raise RuntimeError('Selected physical adapter is missing or ambiguous')
    return matches[0]['Status']


def outage_observed(baseline, status, adapter, now):
    guest=status.get('guest',{})
    checks=guest.get('checks',{})
    return (adapter in ('Disconnected','Disabled','Not Present','Down')
        and status.get('heartbeat_sent') is False and status.get('vm_running') is True
        and 0<=now-status.get('observed_at',0)<=120
        and status.get('observed_at',0)>baseline.get('observed_at',0)
        and guest.get('boot_id')==baseline['guest']['boot_id']
        and all(checks.get(k) is True for k in ('services','sample','lab_scope')))


def recovered(baseline, status, adapter, restored_at, now):
    guest=status.get('guest',{})
    return (adapter=='Up' and status.get('healthy') is True
        and status.get('heartbeat_sent') is True and status.get('vm_running') is True
        and restored_at<=status.get('observed_at',0)<=now
        and now-status.get('observed_at',0)<=120
        and guest.get('boot_id')==baseline['guest']['boot_id']
        and guest.get('last_sample_at',0)>=restored_at
        and set(guest.get('watchdog_polls',{}))=={'alerts','supervisor'}
        and all(v>=restored_at for v in guest['watchdog_polls'].values()))


def arm(directory, identity, script):
    status=json.loads((monitor.DIRECTORY/'host-status.json').read_text())
    if not status.get('healthy') or not status.get('heartbeat_sent') or not 0<=time.time()-status['observed_at']<=120:
        raise RuntimeError('Fresh healthy heartbeat baseline required')
    if monitor.virtual_machine()!='running' or adapter_status(identity)!='Up':
        raise RuntimeError('Owned VM and selected physical adapter must be up')
    checkpoint=recovery.checkpoint(script)
    directory.mkdir(exist_ok=False)
    recovery.save(directory,'armed.json',dict(armed_at=time.time(),adapter_guid=str(identity),
        vm_uuid=monitor.VM_UUID,status=status,checkpoint=checkpoint,checkpoint_script=str(script),
        checkpoint_script_sha256=recovery.digest(script),monitor_sha256=recovery.digest(monitor.DIRECTORY/'host_monitor.py')))
    recovery.save(directory,'status.json',dict(phase='awaiting_operator_cable_disconnect',observed_at=time.time()))


def watch(directory):
    before=json.loads((directory/'armed.json').read_text())
    script=Path(before['checkpoint_script'])
    if before['vm_uuid']!=monitor.VM_UUID or recovery.digest(script)!=before['checkpoint_script_sha256'] or recovery.digest(monitor.DIRECTORY/'host_monitor.py')!=before['monitor_sha256']:
        raise RuntimeError('Armed deployment identity changed')
    identity=uuid.UUID(before['adapter_guid'])
    began=time.time();deadline=time.monotonic()+2700
    down_since=None;last_down=None;restored_at=None;outage_samples=[]
    rows=[];qualified=False
    while time.monotonic()<deadline:
        now=time.time();adapter=adapter_status(identity)
        status=json.loads((monitor.DIRECTORY/'host-status.json').read_text())
        rows.append(dict(observed_at=now,adapter=adapter,status=status))
        recovery.save(directory,'observations.json',rows)
        if outage_observed(before['status'],status,adapter,now):
            if down_since is None:down_since=now
            last_down=now
            if not outage_samples or status['observed_at']!=outage_samples[-1]['observed_at']:
                outage_samples.append(status)
            if now-down_since>=180 and len(outage_samples)>=3:qualified=True
            recovery.save(directory,'status.json',dict(phase='observing_physical_outage',observed_at=now,
                qualified_outage_seconds=round(now-down_since,1),outage_observation_qualified=qualified))
        elif adapter=='Up':
            if not qualified:
                down_since=None;last_down=None;outage_samples=[]
            elif restored_at is None:
                restored_at=now
        else:
            # A stale/failed observation must not count toward a continuous outage.
            if not qualified:down_since=None;last_down=None;outage_samples=[]
        if qualified and restored_at is not None and recovered(before['status'],status,adapter,restored_at,now):
            checkpoint=recovery.checkpoint(script)
            if any(checkpoint[k]!=before['checkpoint'][k] for k in ('server_sha256','policy_sha256')):
                raise RuntimeError('Recovered runtime changed')
            if any(v['quick_check']!='ok' or v.get('pending',0)!=0 for v in checkpoint['databases'].values()):
                time.sleep(10);continue
            if checkpoint['status']['samples']<before['checkpoint']['status']['samples']:
                raise RuntimeError('Evidence sample count moved backwards')
            recovery.save(directory,'result.json',dict(passed=True,scope='operator-disconnected selected physical adapter',
                adapter_guid=str(identity),vm_uuid=monitor.VM_UUID,adapter_down_seconds=round(last_down-down_since,1),
                outage_samples=outage_samples,after=status,checkpoint=checkpoint,elapsed_seconds=round(now-began,1),
                external_DOWN_UP_receipt_confirmed=False,business_pilot_started=False))
            recovery.save(directory,'status.json',dict(phase='passed_pending_external_receipt_confirmation',observed_at=time.time()))
            return
        time.sleep(10)
    raise RuntimeError('Physical outage/recovery was not qualified within 45 minutes')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--arm',action='store_true')
    parser.add_argument('--adapter-guid',type=uuid.UUID)
    parser.add_argument('--checkpoint-script',type=Path)
    args=parser.parse_args();directory=args.output.resolve()
    if not directory.is_relative_to((monitor.REPOSITORY/'artifacts').resolve()):
        raise ValueError('Evidence must stay in repository artifacts')
    try:
        if args.arm:
            if args.adapter_guid is None or args.checkpoint_script is None:
                raise ValueError('Adapter and checkpoint script required to arm')
            script=args.checkpoint_script.resolve(strict=True)
            if not script.is_relative_to((monitor.REPOSITORY/'artifacts').resolve()):
                raise ValueError('Checkpoint script must belong to repository artifacts')
            arm(directory,args.adapter_guid,script)
        else:
            watch(directory)
    except Exception as error:
        if directory.is_dir():recovery.save(directory,'status.json',dict(phase='failed',observed_at=time.time(),error=str(error)))
        raise
