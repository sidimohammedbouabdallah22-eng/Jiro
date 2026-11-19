"""Arm and collect a bounded Windows-restart/logon recovery qualification."""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import time

import reference_host_monitor as monitor


def windows_boot():
    result=monitor.command(['powershell.exe','-NoProfile','-Command',
        "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')"],timeout=30)
    if result.returncode:
        raise RuntimeError('Windows boot identity unavailable')
    value=result.stdout.strip()
    return value,datetime.fromisoformat(value.replace('Z','+00:00')).timestamp()


def save(directory, name, value):
    path=directory/name
    temporary=path.with_name(path.name+'.next')
    temporary.write_text(json.dumps(value,indent=2)+'\n')
    temporary.replace(path)


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source,'sha256').hexdigest()


def checkpoint(path):
    response=subprocess.run([str(value) for value in [*monitor.SSH,'sudo python3 -']],
        input=path.read_bytes(),capture_output=True,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
    if response.returncode or len(response.stdout)>1<<20:
        raise RuntimeError('Owned guest recovery checkpoint unavailable')
    value=json.loads(response.stdout)
    if not value['passed']:
        raise RuntimeError('Owned guest recovery checkpoint is unhealthy')
    return value


def ready_after_boot(before, after, boot_epoch, now):
    guest=after.get('guest',{})
    return (after.get('healthy') is True and after.get('heartbeat_sent') is True
        and after.get('vm_running') is True
        and boot_epoch<=after.get('observed_at',0)<=now
        and now-after.get('observed_at',0)<=120
        and guest.get('boot_id') not in (None,before['status']['guest']['boot_id'])
        and guest.get('last_sample_at',0)>=boot_epoch
        and set(guest.get('watchdog_polls',{}))=={'alerts','supervisor'}
        and all(value>=boot_epoch for value in guest.get('watchdog_polls',{}).values()))


def arm(directory, script):
    directory.mkdir(exist_ok=False)
    status=json.loads((monitor.DIRECTORY/'host-status.json').read_text())
    if not status['healthy'] or not status['heartbeat_sent'] or time.time()-status['observed_at']>120:
        raise RuntimeError('Fresh healthy baseline required before arming restart')
    if monitor.virtual_machine()!='running':
        raise RuntimeError('Owned VM must be running before restart qualification')
    boot,epoch=windows_boot()
    live=checkpoint(script)
    value=dict(armed_at=time.time(),windows_boot_utc=boot,windows_boot_epoch=epoch,status=status,
        checkpoint=live,checkpoint_script=str(script),checkpoint_script_sha256=digest(script),
        deployed_monitor_sha256=digest(monitor.DIRECTORY/'host_monitor.py'),vm_uuid=monitor.VM_UUID)
    save(directory,'armed.json',value)
    save(directory,'status.json',dict(phase='awaiting_user_windows_restart',observed_at=time.time()))


def verify(directory):
    if (directory/'result.json').exists():
        return
    before=json.loads((directory/'armed.json').read_text())
    boot,epoch=windows_boot()
    if boot==before['windows_boot_utc']:
        save(directory,'status.json',dict(phase='windows_restart_not_observed',observed_at=time.time()))
        return
    if before['vm_uuid']!=monitor.VM_UUID or digest(monitor.DIRECTORY/'host_monitor.py')!=before['deployed_monitor_sha256']:
        raise RuntimeError('Armed deployment identity changed')
    script=Path(before['checkpoint_script'])
    if digest(script)!=before['checkpoint_script_sha256']:
        raise RuntimeError('Armed checkpoint collector changed')
    save(directory,'status.json',dict(phase='waiting_for_post_logon_recovery',observed_at=time.time(),windows_boot_utc=boot))
    deadline=time.monotonic()+900
    while True:
        after=json.loads((monitor.DIRECTORY/'host-status.json').read_text())
        if ready_after_boot(before,after,epoch,time.time()):
            break
        if time.monotonic()>deadline:
            raise RuntimeError('Post-logon recovery did not become healthy within fifteen minutes')
        time.sleep(5)
    live=checkpoint(script)
    for field in ['server_sha256','policy_sha256']:
        if live[field]!=before['checkpoint'][field]:
            raise RuntimeError('Recovered executable or policy differs from the armed deployment')
    for name in ['evidence','alerts','supervisor']:
        if live['databases'][name]['quick_check']!='ok' or live['databases'][name].get('pending',0)!=0:
            raise RuntimeError('Recovered monitoring store integrity or delivery check failed')
    if live['status']['samples']<before['checkpoint']['status']['samples']:
        raise RuntimeError('Recovered evidence sample count moved backwards')
    save(directory,'result.json',dict(passed=True,scope='physical Windows restart followed by interactive logon',
        before_windows_boot_utc=before['windows_boot_utc'],after_windows_boot_utc=boot,
        vm_uuid=monitor.VM_UUID,status=after,checkpoint=live,
        elapsed_since_windows_boot_seconds=round(time.time()-epoch,1),
        physical_pc_network_outage_tested=False,business_pilot_started=False))
    save(directory,'status.json',dict(phase='passed',observed_at=time.time()))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--arm',action='store_true')
    parser.add_argument('--checkpoint-script',type=Path)
    args=parser.parse_args()
    directory=args.output.resolve()
    if not directory.is_relative_to((monitor.REPOSITORY/'artifacts').resolve()):
        raise ValueError('Qualification output must stay inside repository artifacts')
    try:
        if args.arm:
            script=args.checkpoint_script.resolve(strict=True)
            if not script.is_relative_to((monitor.REPOSITORY/'artifacts').resolve()):
                raise ValueError('Checkpoint collector must belong to repository artifacts')
            arm(directory,script)
        else:
            verify(directory)
    except Exception as error:
        if directory.is_dir():
            save(directory,'status.json',dict(phase='failed',observed_at=time.time(),error=str(error)))
        raise
