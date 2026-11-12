"""Read-only host/guest clock agreement checks before WSL qualification traffic."""
import json
import math
import time


GUEST_SAMPLE = '''import json,time
from pathlib import Path
print(json.dumps(dict(monotonic=time.monotonic(), raw=time.clock_gettime(time.CLOCK_MONOTONIC_RAW),
    wall=time.time(), clocksource=Path('/sys/devices/system/clocksource/clocksource0/current_clocksource').read_text().strip())))'''


def assess(samples):
    if len(samples) != 3:
        raise ValueError('three clock observations required')
    clocks = set()
    for sample in samples:
        values = [sample['host_before'], sample['host_after']]
        values.extend(sample['guest'][name] for name in ['monotonic', 'raw', 'wall'])
        if not all(isinstance(value, (int, float)) and math.isfinite(value) for value in values):
            raise ValueError('nonfinite clock observation')
        if not 0 <= sample['host_after'] - sample['host_before'] <= .5:
            raise ValueError('clock observation round trip exceeded 500 ms')
        clocks.add(sample['guest']['clocksource'])
    if len(clocks) != 1 or not next(iter(clocks)):
        raise ValueError('clocksource changed during observation')
    windows = []
    for before, after in zip(samples, samples[1:]):
        lower = after['host_before'] - before['host_after']
        upper = after['host_after'] - before['host_before']
        if lower < 29:
            raise ValueError('clock observation window shorter than 29 seconds')
        deltas = {name:after['guest'][name] - before['guest'][name] for name in ['monotonic', 'raw', 'wall']}
        healthy = all(lower - (.25 if name == 'wall' else .1) <= delta <= upper + (.25 if name == 'wall' else .1)
                      for name, delta in deltas.items())
        windows.append(dict(host_lower_seconds=lower, host_upper_seconds=upper, guest_seconds=deltas, healthy=healthy))
    return dict(passed=all(window['healthy'] for window in windows), clocksource=next(iter(clocks)), windows=windows)


def observe(read_guest, sleep=time.sleep, monotonic=time.monotonic):
    samples = []
    for index in range(3):
        if index:
            sleep(30)
        before = monotonic()
        guest = json.loads(read_guest(GUEST_SAMPLE))
        samples.append(dict(host_before=before, host_after=monotonic(), guest=guest))
    return dict(samples=samples, **assess(samples))
