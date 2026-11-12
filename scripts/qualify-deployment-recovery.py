"""Qualify named private-CA TLS and Keycloak recovery in an owned VirtualBox VM."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shlex
import subprocess
import tarfile
import time
import uuid


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vm',required=True)
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--disposable-vm',required=True,action='store_true')
    parser.add_argument('--browser', action='store_true', help='Require the prepared guest Chromium runtime and UI recovery checks')
    parser.add_argument('--browser-runtime', type=Path, help='Verified preparation runtime.json (required with --browser)')
    args=parser.parse_args();repo=Path(__file__).resolve().parents[1]
    assert re.fullmatch(r'openwaf-m2-24\.04-[a-f0-9]{8}',args.vm)
    package=args.package.resolve(strict=True);package_sha=hashlib.sha256(package.read_bytes()).hexdigest()
    assert package_sha==Path(str(package)+'.sha256').read_text().split()[0]
    with tarfile.open(package) as tar: server_sha=hashlib.sha256(tar.extractfile('usr/lib/openwaf/waf-server').read()).hexdigest()
    tag=uuid.uuid4().hex[:8];out=repo/'artifacts'/('m4-deployment-recovery-'+tag);out.mkdir()
    spec=importlib.util.spec_from_file_location('permissions',repo/'scripts/qualify-applications.py')
    permissions=importlib.util.module_from_spec(spec);spec.loader.exec_module(permissions);permissions.restrict_artifacts(out)
    source=out/'source';source.mkdir();hashes={}
    relatives = ['scripts/qualify-deployment-recovery.py', 'scripts/m4_identity_recovery_guest.py', 'scripts/m4_identity_client.py', 'scripts/m2_guest.py', 'scripts/m4_guest.py', 'scripts/m4_business_recovery_guest.py', 'scripts/m4_business_guest.py', 'scripts/owned_lab_environment.py', 'tools/application-check/images.lock.json']
    if args.browser:
        relatives += ['scripts/m4_identity_browser.py', 'scripts/prepare-identity-browser.py', 'tools/ui-check/identity-recovery.cjs']
    for relative in relatives:
        path=repo/relative;data=path.read_bytes();(source/path.name).write_bytes(data);hashes[relative]=hashlib.sha256(data).hexdigest()
    report=dict(passed=False,vm=args.vm,package_sha256=package_sha,server_sha256=server_sha,sources=hashes,browser_requested=args.browser)
    if args.browser:
        assert args.browser_runtime is not None
        data=args.browser_runtime.resolve(strict=True).read_bytes()
        (source/'browser-runtime.json').write_bytes(data)
        report['browser_runtime_sha256']=hashlib.sha256(data).hexdigest()
    vbox=r'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
    def run(argv,timeout=120,check=True):
        result=subprocess.run([str(x) for x in argv],capture_output=True,text=True,timeout=timeout)
        if check and result.returncode:
            (out/'failure.private.txt').write_text(result.stdout+result.stderr)
            raise RuntimeError('Qualification command failed; private details retained at '+str(out))
        return result
    def info():
        for attempt in range(60):
            result=run([vbox,'showvminfo',args.vm,'--machinereadable'],check=False)
            if result.returncode==0:return result.stdout
            time.sleep(1)
        raise RuntimeError('VM metadata unavailable')
    vm_dir=repo/'artifacts/m2-vms'/args.vm
    settings=info()
    report['vm_profile']=dict(cpus=int(re.search(r'^cpus=(\d+)$',settings,re.M)[1]),
                             memory_mib=int(re.search(r'^memory=(\d+)$',settings,re.M)[1]))
    port=re.search(r'Forwarding\(0\)="ssh,tcp,127\.0\.0\.1,(\d+),,22"',settings)[1]
    options=['-i',vm_dir/'identity','-o','BatchMode=yes','-o','ConnectTimeout=5','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=3','-o','StrictHostKeyChecking=yes','-o',f'UserKnownHostsFile={vm_dir/"known_hosts"}']
    ssh=['ssh',*options,'-p',port,'qualifier@127.0.0.1'];scp=['scp',*options,'-P',port]
    root='/var/lib/owaf-m2-'+tag
    try:
        if 'VMState="poweroff"' in info():run([vbox,'startvm',args.vm,'--type','headless'])
        for attempt in range(90):
            if run([*ssh,'true'],check=False).returncode==0:break
            time.sleep(2)
        else:raise RuntimeError('SSH unavailable')
        remote_sources='/tmp/owaf-identity-sources-'+tag
        run([*ssh,'mkdir -m 700 '+remote_sources])
        run([*scp,*source.iterdir(),'qualifier@127.0.0.1:'+remote_sources+'/'])
        remote='/tmp/owaf-identity-'+tag+'.tar.gz';run([*scp,package,'qualifier@127.0.0.1:'+remote])
        print('Running verified-HTTPS and real identity-provider recovery',flush=True)
        result=run([*ssh,shlex.join(['sudo','python3',remote_sources+'/m4_identity_recovery_guest.py','--sources',remote_sources,'--root',root,'--package',remote,'--package-sha256',package_sha,'--server-sha256',server_sha]+(['--browser'] if args.browser else []))],timeout=2400,check=False)
        (out/'guest.private.log').write_text(result.stdout+result.stderr)
        # Retrieve failure evidence too, without replacing earlier attempts.
        run([*scp,f'qualifier@127.0.0.1:{root}/identity-evidence.private.tar.gz',out/'identity-evidence.private.tar.gz'],check=False)
        assert result.returncode==0,'Guest drill failed; see private guest log'
        report['drill']=json.loads(result.stdout);assert report['drill']['passed']
        assert hashlib.sha256((out/'identity-evidence.private.tar.gz').read_bytes()).hexdigest()==report['drill']['capture_sha256']
        for relative,expected in hashes.items():assert hashlib.sha256((repo/relative).read_bytes()).hexdigest()==expected
        if args.browser:
            assert hashlib.sha256(args.browser_runtime.read_bytes()).hexdigest()==report['browser_runtime_sha256']
        report['passed']=True
    finally:
        if 'VMState="running"' in info():
            run([*ssh,'sudo poweroff'],check=False)
            for attempt in range(60):
                if 'VMState="poweroff"' in info():break
                time.sleep(1)
        report['vm_powered_off']='VMState="poweroff"' in info()
        (out/'result.json').write_text(json.dumps(report,indent=2)+'\n')
        print(out/'result.json',flush=True)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('qualification requires assertions')
    main()
