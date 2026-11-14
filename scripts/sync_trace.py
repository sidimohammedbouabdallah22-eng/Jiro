"""Owned-gateway sync syscall diagnostics. Traced runs never qualify endurance."""
import hashlib
import math
import os
from pathlib import Path
import re
import time


LINE=re.compile(r'^([0-9]+\.[0-9]+) (fsync|fdatasync)\((-?[0-9]+)(?:<([^>]*)>)?\)\s+=\s+(-?[0-9]+)(?:\s+([A-Z][A-Z0-9_]+).*?)?\s+<([0-9.]+)>$')


def parse_line(line,root):
    match=LINE.fullmatch(line.strip())
    if not match:return dict(kind='incomplete' if 'unfinished' in line or 'resumed>' in line else 'unparsed')
    wall,call,fd,path,result,errno,elapsed=match.groups()
    wall,elapsed=float(wall),float(elapsed)
    if not math.isfinite(wall) or not math.isfinite(elapsed) or wall<=0 or elapsed<0:return dict(kind='unparsed')
    base=str(root).rstrip('/')+'/state'
    path=(path or '').removesuffix(' (deleted)')
    role={base+'/events.db':'events',base+'/events.db-journal':'journal',base:'directory'}.get(path,'other')
    return dict(kind='complete',wall=wall,seconds=elapsed,syscall=call,fd=int(fd),result=int(result),errno=errno,role=role)


def tracer_pid(pid):
    try:return int(re.search(r'^TracerPid:\s+(\d+)',Path(f'/proc/{pid}/status').read_text(),re.M)[1])
    except (OSError,TypeError):return 0


def identity(root,f,command):
    root=Path(root)
    if not re.fullmatch(r'/var/lib/owaf-joint-[a-f0-9]{8}',str(root)) or root.resolve()!=root:raise ValueError('owned_trace_root_required')
    pid=int(command(['systemctl','show',f['units']['gateway'],'-p','MainPID','--value']))
    if pid<=1 or Path(f'/proc/{pid}/exe').resolve()!=root/'waf-server':raise ValueError('owned_gateway_required')
    fields=Path(f'/proc/{pid}/stat').read_text().split(')',1)[1].split()
    digest=hashlib.sha256(Path(f'/proc/{pid}/exe').read_bytes()).hexdigest()
    if digest!=f['server_sha256']:raise ValueError('gateway_binary_changed')
    return dict(pid=pid,start_ticks=int(fields[19]),server_sha256=digest)


def start(root,f,command):
    root=Path(root);target=identity(root,f,command)
    if not f.get('joint_io_screen') or not f.get('sync_trace'):raise ValueError('explicit_io_trace_required')
    if tracer_pid(target['pid']) or list(root.glob('gateway-sync.*')):raise ValueError('existing_trace_refused')
    binary=Path('/usr/bin/strace');digest=hashlib.sha256(binary.read_bytes()).hexdigest()
    version=command([binary,'--version']).splitlines()[0]
    command(['systemd-run','--collect','--unit='+f['units']['trace'],'--property=Slice=jiro-m4.slice',
        '--property=MemoryMax=128M','--property=TasksMax=32','--property=RuntimeMaxSec=600',
        '--property=LimitFSIZE=1M','--property=UMask=0077','--property=KillSignal=SIGINT','--property=TimeoutStopSec=10',
        binary,'-ff','-qq','-ttt','-T','-yy','-e','trace=fsync,fdatasync','-e','signal=none','-o',root/'gateway-sync','-p',str(target['pid'])])
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        actual=tracer_pid(target['pid'])
        owner=int(command(['systemctl','show',f['units']['trace'],'-p','MainPID','--value'],check=False) or '0')
        if actual>1 and actual==owner:
            assert identity(root,f,command)==target
            return dict(target=target,tracer_pid=actual,binary_sha256=digest,version=version,wall=time.time(),monotonic=time.monotonic(),syscalls=['fsync','fdatasync'],signal_payloads=False)
        time.sleep(.05)
    raise RuntimeError('gateway_trace_attach_failed')


def stop(root,f,command):
    root=Path(root);metadata=f['sync_trace_start'];target=metadata['target']
    command(['systemctl','stop',f['units']['trace']],check=False)
    result=dict(start=metadata,stopped_wall=time.time(),stopped_monotonic=time.monotonic(),detached=tracer_pid(target['pid'])==0,files={})
    try:
        result['target_unchanged']=identity(root,f,command)==target
        files=sorted(root.glob('gateway-sync.*'))
        assert 1<=len(files)<=512 and sum(p.stat().st_size for p in files)<=8<<20
        for path in files:
            assert re.fullmatch(r'gateway-sync\.[1-9][0-9]{0,9}',path.name) and not path.is_symlink() and path.resolve().parent==root
            assert path.stat().st_size<1<<20
            result['files'][path.name]=hashlib.sha256(path.read_bytes()).hexdigest()
        result['complete']=result['detached'] and result['target_unchanged']
    except (OSError,AssertionError,ValueError):result.update(complete=False,error='trace_capture_unavailable',files={})
    return result
