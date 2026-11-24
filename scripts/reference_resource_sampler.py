"""Independent, bounded Linux resource recorder for the owned reference screen."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time


ROOT=Path('/var/lib/owaf-joint-066eb686')


def pressure(name):
    try:
        result={}
        for line in Path('/proc/pressure/'+name).read_text().splitlines():
            kind,*fields=line.split();result[kind]={k:float(v) for k,v in (f.split('=') for f in fields)}
        return result
    except (OSError,ValueError):return None


def cpu_percent(before, after):
    total=sum(after)-sum(before)
    idle=(after[3]+after[4])-(before[3]+before[4])
    return 100*(1-idle/total) if total>0 and 0<=idle<=total else None


def record(output, stop, seconds, generator, allocation=None, members=None):
    if allocation is not None:
        from linux_cgroup_resources import capture, interval
    previous=None;began=time.monotonic()
    previous_allocation=None
    groups={}
    for name in ['gateway','collector']:
        result=subprocess.run(['systemctl','show','owaf-joint-066eb686-'+name+'.service',
            '-p','ControlGroup','--value'],capture_output=True,text=True,timeout=5)
        path=Path('/sys/fs/cgroup'+result.stdout.strip())
        if result.returncode==0 and path.is_relative_to('/sys/fs/cgroup'):
            groups[name]=path
    with output.open('x',encoding='utf-8') as stream:
        os.chmod(output,0o600)
        while not stop.exists() and time.monotonic()-began<seconds:
            started=time.monotonic()
            values=[int(v) for v in Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
            memory=dict(line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())
            item=dict(observed_at=time.time(),monotonic=started,
                monotonic_raw=time.clock_gettime(time.CLOCK_MONOTONIC_RAW),sampler_pid=os.getpid(),
                available_memory_kib=int(memory['MemAvailable'].split()[0]),
                pressure={name:pressure(name) for name in ('cpu','io','memory')})
            if allocation is not None:
                # Host-wide fields remain diagnostics. A failed capture/interval
                # cannot silently become evidence of spare allocation capacity.
                try:
                    current=capture(allocation,members)
                    item['allocation_sample']=current
                    if previous_allocation is not None:
                        item['allocation_interval']=interval(previous_allocation,current)
                    else:item['allocation_interval_unavailable']=True
                    previous_allocation=current
                except (OSError,ValueError,KeyError,IndexError) as error:
                    item['invalid_allocation_sample']=type(error).__name__
                    previous_allocation=None
            item['cgroup_cpu']={}
            for name,path in groups.items():
                try:item['cgroup_cpu'][name]={k:int(v) for k,v in (line.split() for line in (path/'cpu.stat').read_text().splitlines())}
                except (OSError,ValueError):item['cgroup_cpu'][name]=None
            if previous:
                percent=cpu_percent(previous,values)
                if percent is not None:item['aggregate_cpu_percent']=percent
                else:item['invalid_cpu_interval']=True
            try:item['generator_schedstat']=[int(v) for v in Path('/proc/'+str(generator)+'/schedstat').read_text().split()]
            except (OSError,ValueError):item['generator_schedstat']=None
            item['probe_duration_ms']=(time.monotonic()-started)*1000
            stream.write(json.dumps(item,separators=(',',':'))+'\n');stream.flush()
            previous=values
            # Never manufacture catch-up samples after a scheduling pause.
            time.sleep(max(0,1-(time.monotonic()-started)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--stop',type=Path,required=True)
    parser.add_argument('--seconds',type=int,default=600);parser.add_argument('--generator',type=int,required=True)
    parser.add_argument('--allocation',help='Complete host cgroup-v2 path of the workload slice')
    parser.add_argument('--members',type=Path,help='JSON object mapping workload names to live PIDs')
    args=parser.parse_args()
    if not 1<=args.seconds<=600 or args.generator<1 or any(not p.resolve().is_relative_to(ROOT) for p in [args.output,args.stop]):
        raise ValueError('Bounded owned-reference recording required')
    if bool(args.allocation)!=bool(args.members):
        parser.error('--allocation and --members are required together')
    members=None
    if args.members:
        if not args.members.resolve().is_relative_to(ROOT) or args.members.stat().st_size>16384:
            raise ValueError('Bounded owned-reference membership manifest required')
        members=json.loads(args.members.read_text())
        if not isinstance(members,dict) or 'generator' not in members or members['generator']!=args.generator:
            raise ValueError('Manifest must explicitly include the generator')
        members=dict(members,sampler=os.getpid())
    record(args.output,args.stop,args.seconds,args.generator,args.allocation,members)
