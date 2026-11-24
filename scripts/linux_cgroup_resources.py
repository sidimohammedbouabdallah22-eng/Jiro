"""Fail-closed cgroup-v2 accounting for a complete, explicitly named workload.

CPU percentages describe consumption of a quota ceiling, not reserved CPU time.
The caller must enumerate every workload process, including load generators.
"""
from fractions import Fraction
from pathlib import Path, PurePosixPath
import re
import time


def cpus(text):
    result = set()
    for part in text.strip().split(','):
        if not re.fullmatch(r'\d+(?:-\d+)?', part):
            raise ValueError('invalid or empty effective CPU set')
        limits = [int(v) for v in part.split('-')]
        first, last = limits[0], limits[-1]
        if not 0 <= first <= last < 65536:
            raise ValueError('CPU set exceeds recorder bounds')
        result.update(range(first, last + 1))
    return result


def number(text):
    if not re.fullmatch(r'\d+', text.strip()):
        raise ValueError('invalid unsigned counter')
    return int(text)


def counters(text):
    result = {}
    for line in text.splitlines():
        key, value = line.split()
        if key in result:
            raise ValueError('duplicate counter')
        result[key] = number(value)
    return result


def group_path(value):
    path = PurePosixPath(value)
    if not value.startswith('/') or value.startswith('//') or '..' in value.split('/') or str(path) != value:
        raise ValueError('noncanonical cgroup path')
    return path


def read(path):
    # Reject links, oversized and disappearing pseudo-files rather than guess.
    if path.is_symlink():
        raise ValueError('cgroup/proc symlink is not evidence')
    with path.open(encoding='ascii') as stream:
        value = stream.read(65537)
    if len(value) > 65536:
        raise ValueError('resource field exceeds recorder bounds')
    return value.strip()


def identity(path):
    stat = path.stat()
    return [stat.st_dev, stat.st_ino]


def controls(path, root=False):
    def field(name):
        try:
            return read(path / name)
        except FileNotFoundError:
            if root:
                return None  # The unified hierarchy root has no quota files.
            raise
    return {name: field(name) for name in
            ('cpu.max', 'cpuset.cpus.effective', 'memory.max')}


def process(pid, allocation, proc):
    if type(pid) is not int or pid < 1:
        raise ValueError('invalid workload PID')
    path = proc / str(pid)
    before = read(path / 'stat')
    # comm may contain spaces and parentheses; field 22 is starttime.
    start = number(before[before.rfind(')') + 2:].split()[19])
    rows = read(path / 'cgroup').splitlines()
    if len(rows) != 1 or not rows[0].startswith('0::'):
        raise ValueError('requires an unambiguous unified cgroup namespace')
    group = group_path(rows[0][3:])
    if not group.is_relative_to(group_path(allocation)):
        raise ValueError('workload process is outside the allocation')
    after = read(path / 'stat')
    if (number(after[after.rfind(')') + 2:].split()[19]) != start
            or read(path / 'cgroup').splitlines() != rows):
        raise ValueError('workload PID changed during capture')
    return dict(pid=pid, start_ticks=start, group=str(group))


def capture(allocation, members, mount=Path('/sys/fs/cgroup'), proc=Path('/proc')):
    """Capture raw evidence; exceptions invalidate the sample, never imply idle."""
    group = group_path(allocation)
    if (str(group) == '/' or not isinstance(members, dict) or not members or len(members) > 64
            or any(not isinstance(name, str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,80}', name) for name in members)):
        raise ValueError('a bounded allocation and named workload are required')
    # A namespace-relative mount can hide a tighter ancestor. Refuse it.
    mounts = [line.split() for line in read(proc / 'self/mountinfo').splitlines()
              if ' - cgroup2 ' in line]
    if len(mounts) != 1 or mounts[0][3] != '/' or mounts[0][4] != str(mount):
        raise ValueError('requires the complete host cgroup-v2 mount')
    leaf = mount.joinpath(*group.parts[1:])
    hierarchy = []
    for path in [leaf, *leaf.parents]:
        if not path.is_relative_to(mount):
            break
        if path.is_symlink() or path.resolve() != path:
            raise ValueError('aliased cgroup path')
        item = dict(path='/' + str(path.relative_to(mount)).replace('\\', '/'),
                    identity=identity(path), controls=controls(path, path == mount))
        if path == mount:
            item['path'] = '/'
        maximum = item['controls']['memory.max']
        item['memory_current'] = number(read(path / 'memory.current')) if maximum not in (None, 'max') else None
        item['memory_events'] = counters(read(path / 'memory.events')) if maximum not in (None, 'max') else {}
        hierarchy.append(item)
    memory = dict(line.split(':', 1) for line in read(proc / 'meminfo').splitlines())
    def kib(key):
        value, unit = memory[key].split()
        if unit != 'kB':
            raise ValueError('unexpected memory unit')
        return number(value) * 1024
    result = dict(version=1, monotonic=time.monotonic(), allocation=allocation,
                  hierarchy=hierarchy, host_total_bytes=kib('MemTotal'),
                  host_available_bytes=kib('MemAvailable'),
                  cpu=counters(read(leaf / 'cpu.stat')),
                  memory_events=counters(read(leaf / 'memory.events')),
                  members={name: process(pid, allocation, proc) for name, pid in members.items()})
    for item in hierarchy:
        path = mount.joinpath(*group_path(item['path']).parts[1:])
        if identity(path) != item['identity'] or controls(path, path == mount) != item['controls']:
            raise ValueError('allocation changed during capture')
    if {name: process(pid, allocation, proc) for name, pid in members.items()} != result['members']:
        raise ValueError('workload changed during capture')
    result['limits'] = limits(result)
    return result


def limits(sample):
    """Recompute limits from raw hierarchy, including parent/sibling pressure."""
    quotas = []
    allowed = None
    memory = sample['host_total_bytes']
    available = min(memory, sample['host_available_bytes'])
    for item in sample['hierarchy']:
        control = item['controls']
        if control['cpu.max'] is not None:
            quota, period = control['cpu.max'].split()
            period = number(period)
            if not period:
                raise ValueError('zero CPU period')
            if quota != 'max':
                quota = number(quota)
                if not quota:
                    raise ValueError('zero CPU quota')
                quotas.append(Fraction(quota, period))
        if control['cpuset.cpus.effective'] is not None:
            current = cpus(control['cpuset.cpus.effective'])
            allowed = current if allowed is None else allowed & current
        if control['memory.max'] not in (None, 'max'):
            maximum = number(control['memory.max'])
            usage = item['memory_current']
            if type(usage) is not int or usage < 0:
                raise ValueError('missing parent memory usage')
            memory = min(memory, maximum)
            available = min(available, max(0, maximum - usage))
    if not allowed or memory <= 0 or available < 0:
        raise ValueError('no usable allocation')
    budget = min([Fraction(len(allowed)), *quotas])
    return dict(cpu_numerator=budget.numerator, cpu_denominator=budget.denominator,
                cpus=sorted(allowed), memory_limit_bytes=memory,
                available_memory_bytes=available)


def interval(before, after):
    """Reject resets, membership changes and control changes as invalid evidence."""
    def frozen(sample):
        return (sample['allocation'], sample['members'],
                [(h['path'], h['identity'], h['controls']) for h in sample['hierarchy']])
    if frozen(before) != frozen(after):
        raise ValueError('allocation or workload identity changed')
    elapsed = after['monotonic'] - before['monotonic']
    if elapsed <= 0:
        raise ValueError('nonadvancing clock')
    deltas = {}
    for field in ('cpu', 'memory_events'):
        if before[field].keys() != after[field].keys():
            raise ValueError('resource counters changed shape')
        deltas[field] = {k: after[field][k] - v for k, v in before[field].items()}
        if any(v < 0 for v in deltas[field].values()):
            raise ValueError('resource counter reset')
    bounded = limits(after)
    budget = Fraction(bounded['cpu_numerator'], bounded['cpu_denominator'])
    ancestor_events = {}
    for old, new in zip(before['hierarchy'], after['hierarchy']):
        if old['memory_events'].keys() != new['memory_events'].keys():
            raise ValueError('ancestor counters changed shape')
        change = {k: new['memory_events'][k] - v for k, v in old['memory_events'].items()}
        if any(v < 0 for v in change.values()):
            raise ValueError('ancestor counter reset')
        ancestor_events[new['path']] = change
    return dict(elapsed_seconds=elapsed,
                allocation_cpu_percent=deltas['cpu']['usage_usec'] / (elapsed * 10000 * float(budget)),
                available_memory_bytes=bounded['available_memory_bytes'],
                cpu_delta=deltas['cpu'], memory_events_delta=deltas['memory_events'],
                ancestor_memory_events_delta=ancestor_events)
