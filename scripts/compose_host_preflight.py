"""Gather read-only Compose host evidence before the reviewed deployment preflight."""
import argparse
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess

import pilot


CGROUP = Path('/sys/fs/cgroup')
IMAGE = re.compile(r'sha256:[0-9a-f]{64}')


def command(*args):
    # Keep command output and Docker inspection errors out of the evidence.
    return subprocess.run(args, capture_output=True, text=True, timeout=15, check=True).stdout.strip()


def affinity_width(cpu_list):
    if not re.fullmatch(r'\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*', cpu_list):
        raise ValueError('invalid process CPU affinity')
    count = 0
    previous = -1
    for item in cpu_list.split(','):
        first, _, last = item.partition('-')
        start, end = int(first), int(last or first)
        if start <= previous or end < start:
            raise ValueError('invalid process CPU affinity')
        count += end - start + 1
        previous = end
    return count


def read_limits(pid, cgroup=CGROUP, proc=Path('/proc')):
    membership, = [line[3:] for line in (proc/str(pid)/'cgroup').read_text().splitlines()
                   if line.startswith('0::')]
    leaf = (cgroup/membership.removeprefix('/')).resolve(strict=True)
    if not leaf.is_relative_to(cgroup.resolve()):
        raise ValueError('invalid cgroup membership')
    quotas = []
    quota_visible = False
    memory = []
    groups = (leaf, *leaf.parents)
    for group in groups:
        if not group.is_relative_to(cgroup):
            break
        cpu = group/'cpu.max'
        if cpu.is_file():
            quota_visible = True
            quota, period = cpu.read_text().split()
            if quota != 'max':
                quotas.append(int(quota)/int(period))
        cap = group/'memory.max'
        if cap.is_file() and (value:=cap.read_text().strip()) != 'max':
            memory.append(int(value))
    cpus = leaf/'cpuset.cpus.effective'
    allowed, = [line.split(':', 1)[1].strip() for line in (proc/str(pid)/'status').read_text().splitlines()
                if line.startswith('Cpus_allowed_list:')]
    quota = min(quotas, default=None)
    ceiling = affinity_width(allowed) if quota_visible else None
    if quota is not None:
        ceiling = min(ceiling, quota)
    return dict(cpus=cpus.read_text().strip() if cpus.is_file() else None,
                process_cpus=allowed, cpu_quota=quota, cpu_ceiling=ceiling,
                memory_bytes=min(memory,default=None))


def state_mount(container, target):
    mount, = [item for item in container['Mounts'] if item['Destination']==target]
    path = Path(mount['Source'])
    stats = path.stat()
    blocks = os.statvfs(path)
    filesystem = command('findmnt','--noheadings','--raw','--output','FSTYPE','--target',str(path))
    if not re.fullmatch(r'[a-zA-Z0-9_.-]+',filesystem):
        raise ValueError('ambiguous filesystem type')
    return dict(fstype=filesystem,free_bytes=blocks.f_bavail*blocks.f_frsize,
                writable=mount['RW'] is True,separate_device=stats.st_dev!=Path('/').stat().st_dev)


def inspect_service(docker, compose, service, target, expected):
    container_id = command(*compose,'ps','--quiet',service)
    if not re.fullmatch(r'[a-f0-9]{64}',container_id):
        raise ValueError('expected one running service replica')
    container, = json.loads(command(*docker,'inspect',container_id))
    state = container['State']
    if state['Running'] is not True or state['Pid'] <= 0:
        raise ValueError('service not running')
    uid, = [line.split()[2] for line in (Path('/proc')/str(state['Pid'])/'status').read_text().splitlines()
            if line.startswith('Uid:')]
    details=dict(image_id=container['Image'],matches_expected_image=container['Image']==expected,
                 non_root=int(uid)>0,
                 read_only_root=container['HostConfig']['ReadonlyRootfs'] is True,
                 limits=read_limits(state['Pid']),state_storage=state_mount(container,target))
    flags=details['limits']
    details['operating_bounds_recorded']=all(flags[key] for key in ('cpus','memory_bytes'))
    return details


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose-file',type=Path,required=True)
    parser.add_argument('--project',required=True)
    parser.add_argument('--gateway',default='jiro')
    parser.add_argument('--collector',default='collector')
    parser.add_argument('--gateway-state',default='/var/lib/jiro')
    parser.add_argument('--collector-state',default='/var/lib/jiro')
    parser.add_argument('--expected-image',required=True)
    parser.add_argument('--docker-socket',type=Path,default=Path('/var/run/docker.sock'))
    parser.add_argument('--monitoring-manifest',type=Path)
    parser.add_argument('--min-gateway-cpus', type=float,
                        help='Require this effective CPU ceiling for the selected workload profile')
    args=parser.parse_args()
    if not IMAGE.fullmatch(args.expected_image):
        parser.error('provide an exact sha256 image ID')
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,62}',args.project):
        parser.error('provide an explicit lowercase Compose project name')
    for value in (args.gateway,args.collector):
        if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}',value):
            parser.error('provide explicit Compose service names')
    if args.gateway==args.collector:
        parser.error('gateway and collector must be distinct services')
    if args.min_gateway_cpus is not None and (not math.isfinite(args.min_gateway_cpus) or args.min_gateway_cpus <= 0):
        parser.error('minimum gateway CPUs must be positive and finite')
    report=dict(schema=1,kind='compose-host-preflight',pilot_started=False,
                deployment_qualified=False,services={},checks={})
    checks=report['checks']
    checks['linux_amd64']=platform.system()=='Linux' and platform.machine() in ('x86_64','AMD64')
    checks['native_linux']=checks['linux_amd64'] and 'microsoft' not in platform.release().lower()
    try:
        socket=args.docker_socket.resolve(strict=True)
        if not socket.is_socket() or not args.compose_file.is_file():
            raise ValueError('require local Docker socket and Compose file')
        docker=('docker','--host','unix://'+str(socket))
        compose=(*docker,'compose','--project-name',args.project,'--file',str(args.compose_file.resolve(strict=True)))
        report['compose_version']=command(*compose,'version','--short')
        for role,name,target in [('gateway',args.gateway,args.gateway_state),('collector',args.collector,args.collector_state)]:
            details=inspect_service(docker,compose,name,target,args.expected_image)
            report['services'][role]=details
            checks[role]=all(details[key] for key in ('matches_expected_image','non_root','read_only_root','operating_bounds_recorded'))
            checks[role+'_state_writable']=details['state_storage']['writable']
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        checks['compose_inventory']=False
    else:
        checks['compose_inventory']=True
    if args.min_gateway_cpus is not None:
        report['min_gateway_cpus'] = args.min_gateway_cpus
        ceiling = report['services'].get('gateway', {}).get('limits', {}).get('cpu_ceiling')
        checks['gateway_cpu_budget'] = ceiling is not None and ceiling >= args.min_gateway_cpus
    checks['live_canaries']=None
    if args.monitoring_manifest:
        try:
            config=pilot.load_manifest(args.monitoring_manifest)
            if config['schema']!=2 or any(not item['url'].startswith('https://') for item in config['canaries']):
                raise ValueError('require business schema and HTTPS canaries')
            accepted,detail=pilot.bounded_probe(config)
            metrics=detail.get('metrics',{})
            checks['live_canaries']=accepted is True
            checks['event_export']=metrics.get('openwaf_event_export_enabled')==1 and metrics.get('openwaf_event_export_healthy')==1
            report['live_checks']=detail.get('checks',{})
            report['metrics']=metrics
        except (OSError,ValueError,KeyError,TypeError):
            checks['live_canaries']=False
    report['checks_passed']=all(value is True for value in checks.values())
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0 if report['checks_passed'] else 1


if __name__=='__main__':
    raise SystemExit(main())
