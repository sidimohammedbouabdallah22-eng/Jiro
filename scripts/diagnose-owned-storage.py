"""Compare Windows and owned WSL storage timing with business services stopped."""
import argparse
import base64
import threading
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback
import uuid

from wsl_fair_lab import acquire_lease


def running():
    raw=subprocess.check_output(['wsl','--list','--running','--quiet'],timeout=15)
    listing=raw.decode('utf-16-le') if b'\0' in raw[:100] else raw.decode('utf-8')
    return {line.strip().casefold() for line in listing.lstrip('\ufeff').splitlines() if line.strip()}


def registered_owned_distribution(config,manifest):
    import winreg
    key=winreg.OpenKey(winreg.HKEY_CURRENT_USER,r'Software\Microsoft\Windows\CurrentVersion\Lxss')
    bases=[]
    try:
        for index in range(winreg.QueryInfoKey(key)[0]):
            with winreg.OpenKey(key,winreg.EnumKey(key,index)) as child:
                name=winreg.QueryValueEx(child,'DistributionName')[0]
                if name==config['distribution']:bases.append(winreg.QueryValueEx(child,'BasePath')[0])
    finally:key.Close()
    if len(bases)!=1:raise ValueError('owned_distribution_registration_missing')
    base=bases[0]
    if base.startswith('\\\\?\\'):base=base[4:]
    if Path(base).resolve()!=(manifest.parent/'distribution').resolve():raise ValueError('distribution_storage_outside_owned_fixture')


def artifact_pressure(path,stop,samples):
    payload=json.dumps(dict(synthetic='x'*(6<<20)),separators=(',',':')).encode()
    try:
        for index in range(16):
            if stop.is_set():break
            begin=time.perf_counter()
            with path.open('xb' if index==0 else 'wb') as output:
                if output.write(payload)!=len(payload):raise OSError('partial_artifact_write')
            samples.append(dict(milliseconds=(time.perf_counter()-begin)*1000,bytes=len(payload)))
            if stop.wait(15):break
    except OSError as error:samples.append(dict(error_type=type(error).__name__))


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--component-binary',type=Path)
    parser.add_argument('--artifact-contention',action='store_true')
    parser.add_argument('--component-io-pressure',action='store_true')
    parser.add_argument('--component-trace-sync',action='store_true',help='Aggregate only owned component fsync/fdatasync counts; diagnostic overhead applies')
    parser.add_argument('--component-arrival-pattern',choices=['paced','paired'],default='paced')
    args=parser.parse_args()
    if (args.artifact_contention or args.component_io_pressure or args.component_trace_sync or args.component_arrival_pattern!='paced') and args.component_binary is None:raise ValueError('component_binary_required')
    if os.name!='nt':raise ValueError('windows_host_required')
    repo=Path(__file__).resolve().parents[1];manifest=args.manifest.resolve(strict=True)
    if manifest.parent.parent!=repo/'artifacts' or not re.fullmatch('m4-wsl-qualification-[0-9]{8}',manifest.parent.name) or manifest.name!='fixture.private.json':
        raise ValueError('owned_fixture_manifest_required')
    config=json.loads(manifest.read_text());distribution=config['distribution']
    if (distribution!='Jiro-M4-'+manifest.parent.name.removeprefix('m4-wsl-qualification-') or not config['fixture_prepared']
        or not re.fullmatch('[a-f0-9]{32}',config['lab_id'])):raise ValueError('invalid_owned_fixture')
    registered_owned_distribution(config,manifest)
    lease=acquire_lease(manifest.parent/'qualification.lock')
    tag=uuid.uuid4().hex[:8];out=repo/'artifacts'/('m4-storage-probe-'+tag);out.mkdir()
    spec=importlib.util.spec_from_file_location('permissions',repo/'scripts/qualify-applications.py');permissions=importlib.util.module_from_spec(spec);spec.loader.exec_module(permissions);permissions.restrict_artifacts(out)
    (out/'source').mkdir();source=(repo/'scripts/storage_probe.py').read_bytes();(out/'source/storage_probe.py').write_bytes(source)
    (out/'source/diagnose-owned-storage.py').write_bytes(Path(__file__).read_bytes())
    result=dict(completed=False,qualification_performed=False,platform_stability_qualified=False,scope='owned-bounded-io-contention-diagnostic' if args.component_io_pressure else 'owned-idle-storage-diagnostic',
        source_sha256=hashlib.sha256(source).hexdigest(),driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),owned_distribution=distribution)
    started=False;keepalive=None;phase='initial-state'
    def run(argv,seconds=30,data=None):
        response=subprocess.run([str(v) for v in argv],input=data,capture_output=True,text=True,timeout=seconds)
        (out/(phase+'.private.log')).write_text(response.stdout+response.stderr,encoding='utf-8')
        if response.returncode:raise RuntimeError('owned_diagnostic_command_failed')
        return response
    try:
        if distribution.casefold() in running():raise ValueError('requires_idle_stopped_distribution')
        result['initially_stopped']=True
        phase='windows-storage';begin=time.monotonic()
        response=run([sys.executable,out/'source/storage_probe.py','--root',out/'windows'],seconds=120)
        result['windows']=json.loads(response.stdout.splitlines()[-1]);result['windows_host_elapsed_seconds']=time.monotonic()-begin
        phase='owned-boot';started=True
        marker=json.loads(run(['wsl','-d',distribution,'-u','root','--exec','cat','/etc/jiro-m4-owned-lab.json'],seconds=90).stdout)
        if marker!=dict(lab_id=config['lab_id'],scope='owned-jiro-m4-lab'):raise ValueError('ownership_marker_mismatch')
        keepalive=subprocess.Popen(['wsl','-d',distribution,'-u','root','--exec','sleep','600'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        phase='source-transfer';remote='/tmp/jiro-storage-'+tag+'.py'
        code="import os,sys,hashlib;os.umask(0o077);data=sys.stdin.read().replace(chr(13)+chr(10),chr(10)).encode('utf-8');f=open("+repr(remote)+",'xb');f.write(data);f.close();print(hashlib.sha256(data).hexdigest())"
        transferred=run(['wsl','-d',distribution,'-u','root','--exec','python3','-c',code],data=source.decode())
        result['guest_source_sha256']=transferred.stdout.strip()
        if result['guest_source_sha256']!=result['source_sha256']:raise ValueError('transferred_probe_source_changed')
        phase='linux-storage';begin=time.monotonic()
        response=run(['wsl','-d',distribution,'-u','root','--exec','systemd-run','--quiet','--wait','--pipe','--collect',
            '--unit=jiro-storage-'+tag,'--property=RuntimeMaxSec=120','--property=MemoryMax=128M','--slice=jiro-m4.slice',
            'python3',remote,'--root','/var/lib/owaf-storage-'+tag,'--owned-wsl-lab-id',config['lab_id']],seconds=140)
        result['linux']=json.loads(response.stdout.splitlines()[-1]);result['linux_host_elapsed_seconds']=time.monotonic()-begin
        if args.component_binary is not None:
            binary=args.component_binary.resolve(strict=True)
            if binary.stat().st_size>64<<20:raise ValueError('bounded_linux_component_binary_required')
            binary_data=binary.read_bytes()
            if not binary_data.startswith(bytes([127,69,76,70])):raise ValueError('bounded_linux_component_binary_required')
            result['component_binary_sha256']=hashlib.sha256(binary_data).hexdigest()
            phase='component-preflight'
            run(['wsl','-d',distribution,'-u','root','--exec','python3','-c',"import shutil;assert shutil.disk_usage('/var/lib').free>256<<20"])
            phase='component-transfer';component_remote='/tmp/jiro-component-'+tag
            code="import os,sys,base64,hashlib;os.umask(0o077);data=base64.b64decode(sys.stdin.buffer.read());f=open("+repr(component_remote)+",'xb');f.write(data);f.close();os.chmod("+repr(component_remote)+",0o700);print(hashlib.sha256(data).hexdigest())"
            transferred=run(['wsl','-d',distribution,'-u','root','--exec','python3','-c',code],data=base64.b64encode(binary_data).decode('ascii'))
            if transferred.stdout.strip()!=result['component_binary_sha256']:raise ValueError('component_binary_transfer_changed')
            result['component_transfer_verified']=True
            trace_path='/tmp/jiro-component-'+tag+'-sync.txt'
            if args.component_trace_sync:
                phase='component-trace-preflight'
                run(['wsl','-d',distribution,'-u','root','--exec','strace','--version'])
            pressure_stop=threading.Event();pressure_samples=[];writer=None
            if args.artifact_contention:
                writer=threading.Thread(target=artifact_pressure,args=(out/'pressure.json',pressure_stop,pressure_samples),daemon=True);writer.start()
            phase='component';begin=time.monotonic()
            try:
                response=run(['wsl','-d',distribution,'-u','root','--exec','systemd-run','--quiet','--wait','--pipe','--collect',
                    '--unit=jiro-component-'+tag,'--property=RuntimeMaxSec=240','--property=MemoryMax=512M','--slice=jiro-m4.slice',
                    *(['strace','-f','-qq','-w','-c','-e','trace=fsync,fdatasync','-o',trace_path] if args.component_trace_sync else []),
                    component_remote,'--root','/var/lib/owaf-component-'+tag,'--seconds','20','--rate','8',*(['--io-pressure'] if args.component_io_pressure else []),*(['--arrival-pattern',args.component_arrival_pattern] if args.component_arrival_pattern!='paced' else [])],seconds=260)
                result['component']=json.loads(response.stdout.splitlines()[-1]);result['component_host_elapsed_seconds']=time.monotonic()-begin
            finally:
                pressure_stop.set()
                if writer is not None:
                    writer.join(timeout=30)
                    if writer.is_alive():raise TimeoutError('artifact_writer_stalled')
                result['artifact_contention']=dict(enabled=args.artifact_contention,interval_seconds=15,samples=pressure_samples)
            result['component_arrival_pattern']=args.component_arrival_pattern
            result['component_trace_sync_enabled']=args.component_trace_sync
            if args.component_trace_sync:
                phase='component-trace-capture'
                code="from pathlib import Path;p=Path("+repr(trace_path)+");assert p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=8192;print(p.read_text(),end='')"
                summary=run(['wsl','-d',distribution,'-u','root','--exec','python3','-c',code]).stdout.encode()
                (out/'component-sync-summary.txt').write_bytes(summary)
                result['component_sync_summary_sha256']=hashlib.sha256(summary).hexdigest()
            result['component_io_pressure_enabled']=args.component_io_pressure
            phase='component-validation'
            if args.component_io_pressure and any(not p.get('io_pressure',{}).get('file_verified') or not p.get('io_pressure',{}).get('samples') or p.get('io_pressure',{}).get('failure') for p in result['component']['profiles']):raise ValueError('component_io_pressure_incomplete')
            if any('error_type' in item for item in pressure_samples):raise ValueError('artifact_writer_failed')
            if len(result['component']['profiles'])!=2 or any(p.get('failure') for p in result['component']['profiles']):raise ValueError('component_profile_incomplete')
            if any(not p['accounting_exact'] or not p['drained'] for p in result['component']['profiles']):raise ValueError('component_accounting_did_not_reconcile')
            phase='component-capture';component_root='/var/lib/owaf-component-'+tag
            members=['3500/events.db','3500/collector.db','10000/events.db','10000/collector.db']
            check="from pathlib import Path;r=Path("+repr(component_root)+");assert r.resolve()==r;names="+repr(members)+";assert all((r/n).is_file() and not (r/n).is_symlink() and (r/n).stat().st_size<=64<<20 for n in names)"
            run(['wsl','-d',distribution,'-u','root','--exec','python3','-c',check])
            captured=subprocess.run(['wsl','-d',distribution,'-u','root','--exec','tar','-C',component_root,'-cf','-',*members],capture_output=True,check=True,timeout=60)
            if len(captured.stdout)>257<<20:raise ValueError('component_capture_too_large')
            with (out/'component-databases.private.tar').open('xb') as capture:capture.write(captured.stdout)
            result['component_capture_sha256']=hashlib.sha256(captured.stdout).hexdigest()

        result['completed']=True
    except BaseException as error:
        result.update(completed=False,failure_phase=phase,failure_type=type(error).__name__)
        (out/'failure.private.log').write_text(traceback.format_exc(),encoding='utf-8')
    finally:
        if started:
            try:
                phase='shutdown-sync';run(['wsl','-d',distribution,'-u','root','--exec','sync'],seconds=30)
            except BaseException:result.update(forced_cleanup=True,completed=False)
            try:
                phase='shutdown';run(['wsl','--terminate',distribution],seconds=30)
                if keepalive is not None:keepalive.wait(timeout=15)
                result['owned_lab_stopped']=distribution.casefold() not in running()
            except BaseException as error:result.update(owned_lab_stopped=False,cleanup_error=type(error).__name__,completed=False)
        else:result['owned_lab_stopped']=distribution.casefold() not in running()
        lease.close()
        result['source_unchanged']=hashlib.sha256((repo/'scripts/storage_probe.py').read_bytes()).hexdigest()==result['source_sha256']
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8');print(out/'result.json',flush=True)
    return 0 if result['completed'] and result['owned_lab_stopped'] and result['source_unchanged'] else 1


if __name__=='__main__':raise SystemExit(main())
