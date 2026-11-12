"""Bounded infrastructure probes; never a WAF or platform-stability qualification."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shlex
import socket
import subprocess
import traceback
import time
import uuid

from owned_vm_watch import OwnedVMWatch


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vm',required=True)
    parser.add_argument('--disposable-vm',action='store_true',required=True)
    parser.add_argument('--cpus',type=int,choices=[1,2],default=1)
    parser.add_argument('--boot-seconds',type=int,default=180)
    parser.add_argument('--cpu-seconds',type=int,default=15)
    parser.add_argument('--browser-launches',type=int,default=10)
    parser.add_argument('--boot-only',action='store_true')
    parser.add_argument('--exercise-failed-shutdown',action='store_true',help='Reserve an unreachable loopback SSH port to test owned-VM fallback shutdown')
    args=parser.parse_args();repo=Path(__file__).resolve().parents[1]
    assert re.fullmatch(r'openwaf-m2-24\.04-[a-f0-9]{8}',args.vm)
    assert 30<=args.boot_seconds<=240 and 1<=args.cpu_seconds<=120 and 0<=args.browser_launches<=30
    tag=uuid.uuid4().hex[:8];out=repo/'artifacts'/('m4-platform-probe-'+tag);out.mkdir()
    spec=importlib.util.spec_from_file_location('permissions',repo/'scripts/qualify-applications.py');permissions=importlib.util.module_from_spec(spec);spec.loader.exec_module(permissions);permissions.restrict_artifacts(out)
    source=out/'source';source.mkdir();hashes={}
    for name in ['scripts/diagnose-owned-vm.py','scripts/owned_vm_watch.py','scripts/m4_platform_probe_guest.py','tools/ui-check/offline-browser-probe.cjs']:
        data=(repo/name).read_bytes();(source/Path(name).name).write_bytes(data);hashes[name]=hashlib.sha256(data).hexdigest()
    report=dict(completed=False,qualification_performed=False,platform_stability_qualified=False,vm=args.vm,
        requested_cpus=args.cpus,boot_only=args.boot_only,expected_failed_shutdown=args.exercise_failed_shutdown,sources=hashes)
    guard=None;ssh=[];reserved=None;started=time.monotonic()
    try:
        guard=OwnedVMWatch(repo/'artifacts/m2-vms'/args.vm,out,r'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe',require_poweroff=True)
        original_cpus=int(guard.before['cpus']);report['original_cpus']=original_cpus
        assert int(guard.before['memory'])==4096
        if args.cpus!=original_cpus:guard.raw('modifyvm',args.vm,'--cpus',args.cpus)
        port=re.fullmatch(r'ssh,tcp,127\.0\.0\.1,(\d+),,22',guard.before['Forwarding(0)'])[1]
        vm=guard.vm_dir;options=['-i',str(vm/'identity'),'-o','BatchMode=yes','-o','ConnectTimeout=5','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=3','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(vm/'known_hosts')]
        ssh=['ssh',*options,'-p',port,'qualifier@127.0.0.1'];scp=['scp',*options,'-P',port]
        guard.start();guard.wait_ssh(ssh,timeout=args.boot_seconds);report['boot_seconds']=time.monotonic()-started
        remote='/tmp/owaf-platform-sources-'+tag
        for command in [[*ssh,'mkdir -m 700 '+remote],[*scp,*map(str,source.iterdir()),'qualifier@127.0.0.1:'+remote+'/']]:
            result=guard.run(command,timeout=30);assert result.returncode==0
        if not args.boot_only:
            command=shlex.join(['sudo','python3',remote+'/m4_platform_probe_guest.py','--root','/var/lib/owaf-platform-'+tag,
                '--seconds',str(args.cpu_seconds),'--browser-launches',str(args.browser_launches)])
            result=guard.run([*ssh,command],timeout=args.cpu_seconds+210)
            (out/'guest.private.log').write_text(result.stdout+result.stderr)
            assert result.returncode==0
            native=json.loads(result.stdout.splitlines()[-1])['result'];assert native['completed'] and native['waf_stopped'] and native['running_containers']==0
            report['probe']=native
        report['completed']=True
    except BaseException as error:
        report.update(failure_type=type(error).__name__,completed=False)
        (out/'failure.private.log').write_text(traceback.format_exc())
        if getattr(error,'output',None) or getattr(error,'stderr',None):
            (out/'partial-command.private.log').write_text(str(getattr(error,'output','') or '')+'\n'+str(getattr(error,'stderr','') or ''))
    finally:
        try:
            if guard is not None:
                shutdown_ssh=list(ssh)
                if args.exercise_failed_shutdown and report['completed']:
                    reserved=socket.socket();reserved.bind(('127.0.0.1',0))
                    shutdown_ssh[shutdown_ssh.index('-p')+1]=str(reserved.getsockname()[1])
                report['cleanup']=guard.shutdown(shutdown_ssh,grace=5)
                if report['cleanup']['vm_powered_off']:
                    guard.raw('modifyvm',args.vm,'--cpus',report['original_cpus'])
                    report['original_cpus_restored']=int(guard.info()['cpus'])==report['original_cpus']
        except BaseException as error:
            report['cleanup_error']=type(error).__name__
            (out/'cleanup-failure.private.log').write_text(traceback.format_exc())
        finally:
            if reserved is not None:reserved.close()
            if guard is not None:guard.close()
            report['seconds']=time.monotonic()-started
            report['sources_unchanged']=all(hashlib.sha256((repo/name).read_bytes()).hexdigest()==value for name,value in hashes.items())
            (out/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(out/'result.json',flush=True)
    return 0 if report['completed'] and report.get('original_cpus_restored') and not report.get('cleanup_error') else 1


if __name__=='__main__':
    if not __debug__:raise RuntimeError('diagnostic requires assertions')
    raise SystemExit(main())
