"""Explicit, pinned allocation mode for the original HTTPS reference screen."""
import math
import re

from linux_cgroup_resources import group_path, interval, limits

SERVER = '8bf337d31fe5006707b0eb3c3dbf56912e25c1c324fc3276ae21493f451829df'
POLICY = '350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94'
ALLOCATION = '/jiro.slice/jiro-m4.slice'
ROLES = {'gateway', 'collector', 'docker', 'containerd', 'relay_dolibarr',
         'relay_prestashop', 'relay_identity', 'dolibarr_app', 'dolibarr_db',
         'prestashop_app', 'prestashop_db', 'identity_idp', 'identity_db', 'generator'}


def validate(profile):
    if (profile['version'] != 2 or profile['server_sha256'] != SERVER
            or profile['policy_sha256'] != POLICY or profile['allocation'] != ALLOCATION
            or not re.fullmatch(r'[a-f0-9]{32}', profile['lab_id'])
            or profile['cleanup_container'] != 'jiro-fresh-os-20261119-dolibarr-app'
            or profile['cleanup_label'] != 'jiro-fresh-os-20261119'):
        raise ValueError('unqualified allocation profile')
    members = profile['members']
    if (set(members) != ROLES or len(set(members.values())) != len(members)
            or any(type(pid) is not int or pid < 2 for pid in members.values())):
        raise ValueError('complete distinct workload membership required')
    return profile


def expected_limits(value):
    return (value['cpu_numerator'] == 4 and value['cpu_denominator'] == 1
            and value['cpus'] == [0, 1, 2, 3] and value['memory_limit_bytes'] == 4 << 30)


def assess_resources(samples, profile):
    """Recompute every interval; never trust a supplied summary or host percent."""
    gates = dict(valid_profile=False, complete_samples=False, stable_workload=False,
                 effective_limits=False, coverage=False, no_memory_failures=False,
                 headroom=False)
    result = dict(passed=False, gates=gates, maximum_60_sample_cpu_percent=None,
                  minimum_available_memory_bytes=None)
    try:
        validate(profile);gates['valid_profile'] = True
        if len(samples) < 240:
            return result
        raw = [row['allocation_sample'] for row in samples]
        gates['complete_samples'] = all(not row.get('invalid_allocation_sample') for row in samples)
        expected = profile['members']
        gates['stable_workload'] = all(
            item['allocation'] == ALLOCATION
            and set(item['members']) == ROLES | {'sampler'}
            and all(item['members'][name]['pid'] == pid for name, pid in expected.items())
            and item['members']['sampler']['pid'] == row['sampler_pid']
            and all(group_path(member['group']).is_relative_to(group_path(ALLOCATION))
                    and member['start_ticks'] > 0 for member in item['members'].values())
            for row, item in zip(samples, raw))
        gates['effective_limits'] = all(expected_limits(limits(item)) for item in raw)
        intervals = [interval(before, after) for before, after in zip(raw, raw[1:])]
        # Each recorded interval must agree with recomputation; missing intervals
        # after a failed capture must not disappear from an average.
        gates['complete_samples'] &= all(row.get('allocation_interval') == value
                                         for row, value in zip(samples[1:], intervals))
        gaps = [value['elapsed_seconds'] for value in intervals]
        gates['coverage'] = (min(gaps) > 0 and max(gaps) <= 5
                             and raw[-1]['monotonic'] - raw[0]['monotonic'] >= 295)
        gates['no_memory_failures'] = all(
            all(events.get(name, 0) == 0 for name in ('max', 'oom', 'oom_kill', 'oom_group_kill'))
            for value in intervals for events in value['ancestor_memory_events_delta'].values())
        windows = []
        for index in range(len(intervals) - 59):
            window = intervals[index:index + 60]
            # Preserve the original 60-interval gate, weighting scheduling gaps.
            windows.append(sum(v['allocation_cpu_percent'] * v['elapsed_seconds'] for v in window)
                           / sum(v['elapsed_seconds'] for v in window))
        cpu = max(windows)
        memory = min(limits(item)['available_memory_bytes'] for item in raw)
        result.update(maximum_60_sample_cpu_percent=cpu, minimum_available_memory_bytes=memory)
        gates['headroom'] = math.isfinite(cpu) and cpu <= 80 and memory >= 256 << 20
    except (ValueError, KeyError, TypeError, IndexError, ZeroDivisionError, OverflowError):
        return result
    result['passed'] = all(gates.values())
    return result
