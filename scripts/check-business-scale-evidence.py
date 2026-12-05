"""Verify per-user workload schedules, resources and durable receipts."""
import argparse
from collections import Counter
import json
from pathlib import Path
import tarfile

from business_user_load import schedule, summary
from joint_business_lab import resources, sha
from peak_business import verify_delivery


def check(path, transport):
    out = path.parent
    report = json.loads(path.read_bytes())
    rows = json.loads((out / 'requests.json').read_bytes())
    files = json.loads((out / 'files.json').read_bytes())
    assert report['business_scale'] and report['completed'] and report['lab_stopped']
    assert report['cleanup']['restored'] and report['lanes_cleanup']['stopped']
    assert report['lab_environment'] == 'wsl2' and report['allocated_cpus'] == 4
    assert report['clock_preflight']['passed']
    assert sha(transport.read_bytes()) == report['package_sha256']
    with tarfile.open(transport) as bundle:
        for executable, field in [('waf-server', 'server_sha256'), ('event-collector', 'collector_sha256')]:
            assert sha(bundle.extractfile('usr/lib/openwaf/' + executable).read()) == report[field]
    for name, digest in report['sources'].items():
        assert sha((out / 'source' / name).read_bytes()) == digest
    raw = (out / 'resources.jsonl').read_bytes()
    assert sha(raw) == report['capture']['resources_sha256']
    samples = [json.loads(line) for line in raw.splitlines()]
    assert all(sample['processes']['gateway']['executable']['sha256'] == report['server_sha256']
               for sample in samples)

    phases = report['phases']
    assert [phase['name'] for phase in phases] in [
        ['scale-half', 'scale-target', 'scale-target-nat', 'scale-double'],
        ['scale-half', 'scale-target', 'scale-target-nat', 'scale-double', 'scale-quadruple'],
    ]
    for phase in phases:
        name = phase['name']
        user_rows = (out / (name + '-users.json')).read_bytes()
        assert sha(user_rows) == phase['users_sha256']
        replay = json.loads(user_rows)
        plan = schedule(*phase['user_mix'], 60)
        assert Counter(app for _, app, _, _ in plan) == replay['offered']
        assert Counter((app, user) for _, app, user, _ in plan) >= Counter(
            (row['app'], row['user']) for row in replay['rows'])
        assert phase['users'] == summary(replay)
        batch = [row for row in rows if row['label'] == name]
        assert Counter(str(row['status']) for row in batch) == phase['statuses']
        assert len(batch) == phase['requests']
        assert sum(row['role'] == 'scale' for row in batch) == len(replay['rows'])
        assert phase['after']['summary']['requests'] - phase['before']['summary']['requests'] == len(batch)
        peers = {row['peer'] for row in batch if row['role'] == 'scale'}
        assert peers == ({'127.0.0.2'} if phase['shared_nat']
                         else {'127.0.0.2', '127.0.0.3', '127.0.0.10', '127.0.0.11'})
        browser_raw = (out / phase['browser_result']).read_bytes()
        assert sha(browser_raw) == phase['browser_result_sha256']
        browser = json.loads(browser_raw)
        assert browser['passed'] == phase['browser_passed'] and len(browser['waves']) == 4
        assert resources(raw.decode(), phase['guest_begin'], phase['guest_end'], 4) == phase['resources']
        expected = (all(app['passed'] for app in phase['users'].values())
                    and phase['responsiveness_passed'] and phase['coverage_passed']
                    and phase['resource_budget_passed'] and not phase['errors']
                    and phase['proxy_errors'] == 0 and phase['latency']['navigation_p95_ms'] <= 2000)
        assert expected == phase['qualified']

    for name, facts in report['scale_controls'].items():
        data = (out / (name + '.json')).read_bytes()
        assert sha(data) == facts['sha256']
        assert facts['users'] == summary(json.loads(data))
    assert set(report['scale_controls']) == {'boundary-direct', 'boundary-protected', 'opening-wave'}
    assert report['opening_wave_qualified'] == all(app['passed'] for app in
        report['scale_controls']['opening-wave']['users'].values())
    assert report['target_qualified'] == report['passed'] == all(phase['qualified'] for phase in phases[1:3])
    assert len(rows) == report['final_status']['summary']['requests']
    assert report['original_policy']['applications'] == report['restored_policy']['applications']
    assert report['customers_before'] == report['customers_after']
    for key in ('orders', 'order_detail'):
        assert report['store_before'][key] == report['store_after'][key]
    committed = [item for item in files if item['committed']]
    checked = report['files_verified']
    assert checked['passed'] and len(committed) == checked['files']
    assert sum(item['bytes'] for item in committed) == checked['bytes']
    assert checked['refused_files_absent'] == len(files) - len(committed)
    delivery = verify_delivery(out, rows, report)
    assert report['delivery_reconciled'] == delivery
    return dict(target_qualified=report['target_qualified'], opening_wave_qualified=report['opening_wave_qualified'],
                requests=len(rows), verified_uploads=len(committed), delivery=delivery)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('result', type=Path)
    parser.add_argument('transport', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.result, args.transport), indent=2))
