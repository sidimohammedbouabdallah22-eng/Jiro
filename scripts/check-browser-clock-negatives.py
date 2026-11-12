"""Reject forged clock/resource claims against an otherwise passing WSL capture."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('browser_evidence', Path(__file__).with_name('check-browser-nat-evidence.py'))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def check(path, package):
    if not __debug__:
        raise RuntimeError('verification requires assertions')
    original_bytes = path.read_bytes()
    positive = checker.check(path, package)
    if not positive['endurance_profile_qualified']:
        raise ValueError('a fully passing endurance capture is required')
    original = json.loads(path.read_text())
    if not original.get('clock_preflight', {}).get('passed'):
        raise ValueError('a verified clock preflight is required')
    mutations = [
        ('active-lab', lambda r:r.update(lab_stopped=False)),
        ('wrong-package', lambda r:r.update(package_sha256='0'*64)),
        ('business-pilot-claim', lambda r:r.update(business_pilot_started=True)),
        ('forged-cpu-allocation', lambda r:r.update(allocated_cpus=8)),
        ('false-clock-result', lambda r:r['clock_preflight'].update(passed=False)),
        ('false-clock-window', lambda r:r['clock_preflight']['windows'][0].update(healthy=False)),
        ('slow-monotonic-clock', lambda r:r['clock_preflight']['samples'][-1]['guest'].update(
            monotonic=r['clock_preflight']['samples'][-1]['guest']['monotonic']-2.5)),
        ('changed-clocksource', lambda r:r['clock_preflight']['samples'][-1]['guest'].update(clocksource='changed')),
        ('unbounded-clock-round-trip', lambda r:r['clock_preflight']['samples'][0].update(
            host_after=r['clock_preflight']['samples'][0]['host_before']+10)),
        ('false-resource-window', lambda r:r['phases'][-1].update(resource_evidence_passed=False)),
        ('pending-final-delivery', lambda r:r['final_status']['storage']['export'].update(pending_records=1)),
        ('false-overall-result', lambda r:r.update(passed=False)),
    ]
    read_text = Path.read_text
    cases = []
    for name, mutate in mutations:
        changed = copy.deepcopy(original)
        mutate(changed)

        def read(candidate, *args, **kwargs):
            return json.dumps(changed) if candidate == path else read_text(candidate, *args, **kwargs)

        # Intercept only the report read. Never rewrite the measured evidence.
        try:
            with patch.object(Path, 'read_text', new=read):
                checker.check(path, package)
        except (AssertionError, ValueError):
            cases.append(dict(name=name, rejected=True))
            continue
        raise AssertionError('forged qualification accepted: '+name)
    assert path.read_bytes() == original_bytes
    return dict(passed=True, cases=cases, checker_sha256=positive['checker_sha256'],
        negative_checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        original_report_sha256=hashlib.sha256(original_bytes).hexdigest(), report_unchanged=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--package', type=Path, required=True)
    args = parser.parse_args()
    result = check(args.report, args.package)
    (args.report.parent/'browser-clock-negative-tests.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
