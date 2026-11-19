"""Windowless local heartbeat runner. No model calls or growing log files."""
import argparse
import json
import msvcrt
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import urllib.request

MODULE_DIRECTORY=Path(__file__).resolve().parent
DIRECTORY=MODULE_DIRECTORY.parent/'artifacts/persistent-monitoring-20261116' if MODULE_DIRECTORY.name=='scripts' else MODULE_DIRECTORY
REPOSITORY=DIRECTORY.parent.parent
VM='openwaf-m2-24.04-d138ebb3'
VM_UUID='98da3d10-4331-481b-a3e0-be09e38dbc7b'
VBOX=Path('C:/Program Files/Oracle/VirtualBox/VBoxManage.exe')
IDENTITY=REPOSITORY/'artifacts/m2-vms'/VM/'identity'
KNOWN_HOSTS=IDENTITY.parent/'known_hosts'
STATUS_COMMAND='sudo python3 /var/lib/owaf-joint-066eb686/observation/status_guest.py'
SSH=['ssh','-i',IDENTITY,'-o','UserKnownHostsFile='+str(KNOWN_HOSTS),
     '-o','StrictHostKeyChecking=yes','-o','BatchMode=yes','-o','ConnectTimeout=5',
     '-p','31051','qualifier@127.0.0.1']


def command(arguments,timeout=20):
    return subprocess.run([str(value) for value in arguments],capture_output=True,text=True,
        timeout=timeout,creationflags=subprocess.CREATE_NO_WINDOW)


def virtual_machine():
    result=command([VBOX,'showvminfo',VM,'--machinereadable'])
    if result.returncode:
        raise RuntimeError('owned_vm_unavailable')
    values=dict(re.findall(r'^(UUID|VMState)="([^"]+)"$',result.stdout,re.M))
    if values.get('UUID')!=VM_UUID:
        raise RuntimeError('owned_vm_identity_mismatch')
    return values['VMState']


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def heartbeat():
    target=(DIRECTORY/'heartbeat-url.private').read_text().strip()
    if not re.fullmatch(r'https://hc-ping\.com/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',target):
        raise ValueError('invalid_heartbeat_target')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    request=urllib.request.Request(target,data=b'',method='POST',headers={'User-Agent':'Jiro-reference-heartbeat/1'})
    with opener.open(request,timeout=5) as response:
        return response.status==200 and response.read(16).strip()==b'OK'


def tick():
    result=dict(observed_at=time.time(),runner_pid=os.getpid(),healthy=False,heartbeat_sent=False,business_pilot_started=False)
    result['host_free_bytes']=shutil.disk_usage(REPOSITORY).free
    try:
        result['vm_running']=virtual_machine()=='running'
        if not result['vm_running']:
            result['reason']='owned_vm_offline'
            return result
        response=command([*SSH,STATUS_COMMAND])
        if response.returncode or len(response.stdout)>8192:
            result['reason']='observation_unreachable'
            return result
        result['guest']=json.loads(response.stdout)
        result['healthy']=result['guest'].get('healthy') is True and result['host_free_bytes']>=5<<30
        if result['healthy'] and not (DIRECTORY/'pause-heartbeat').exists():
            if (DIRECTORY/'heartbeat-url.private').exists():
                result['heartbeat_sent']=heartbeat()
            else:
                result['reason']='external_target_pending'
    except Exception:
        result['reason']='monitor_check_failed'
    return result


def save(result,name='host-status.json'):
    temporary=DIRECTORY/(name+'.tmp')
    temporary.write_text(json.dumps(result,indent=2)+'\n')
    os.replace(temporary,DIRECTORY/name)


def start_owned_vm():
    if not (DIRECTORY/'enabled').exists():
        return dict(action='disabled')
    state=virtual_machine()
    if shutil.disk_usage(REPOSITORY).free<5<<30:
        return dict(action='disk_floor',state_before=state)
    if state not in ('poweroff','saved','aborted'):
        if state=='running' and (DIRECTORY/'cold-start-pending').exists():
            return cold_start_resumed_guest(state)
        return dict(action='unchanged',state_before=state)
    if state=='saved':
        (DIRECTORY/'cold-start-pending').touch()
    result=command([VBOX,'startvm',VM,'--type','headless'],timeout=45)
    if result.returncode:
        raise RuntimeError('owned_vm_start_failed')
    if state=='saved':
        return cold_start_resumed_guest(state)
    (DIRECTORY/'cold-start-pending').unlink(missing_ok=True)
    return dict(action='started',state_before=state,state_after=virtual_machine())


def cold_start_resumed_guest(previous):
    # The owned VM can reach firmware network boot on a warm reboot after resume.
    # Keep this marker until a clean shutdown and cold start have both completed.
    deadline=time.monotonic()+120
    while True:
        state=virtual_machine()
        if state=='poweroff':
            break
        if state=='running':
            result=command([*SSH,'sudo test -f /var/lib/owaf-joint-066eb686/observation/installation.json && sudo systemctl poweroff'],timeout=20)
            if result.returncode not in (0,255):
                raise RuntimeError('owned_guest_shutdown_failed')
        if time.monotonic()>=deadline:
            raise RuntimeError('owned_guest_shutdown_deadline')
        time.sleep(2)
    result=command([VBOX,'startvm',VM,'--type','headless'],timeout=45)
    if result.returncode:
        raise RuntimeError('owned_vm_cold_start_failed')
    (DIRECTORY/'cold-start-pending').unlink(missing_ok=True)
    return dict(action='cold_started_after_resume',state_before=previous,state_after=virtual_machine(),
        graceful_guest_shutdown=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--once',action='store_true')
    parser.add_argument('--start-vm',action='store_true')
    args=parser.parse_args()
    with (DIRECTORY/'runner.lock').open('a+b') as lease:
        lease.seek(0,2)
        if lease.tell()==0:
            lease.write(b'0')
            lease.flush()
        lease.seek(0)
        try:
            msvcrt.locking(lease.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            return
        if args.start_vm:
            try:
                startup=start_owned_vm()
            except Exception:
                save(dict(observed_at=time.time(),action='startup_failed'),'startup-result.json')
                raise
            save(dict(observed_at=time.time(),**startup),'startup-result.json')
        while (DIRECTORY/'enabled').exists() or args.once:
            began=time.monotonic()
            save(tick())
            if args.once:
                return
            time.sleep(max(1,60-(time.monotonic()-began)))


if __name__=='__main__':
    main()
