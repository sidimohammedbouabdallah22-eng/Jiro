"""Verify retained exact-image business load, resources, files and receipts."""
import argparse
from collections import Counter
import json
from pathlib import Path
import tarfile

from joint_business_lab import resources, sha
from peak_business import assess_business, verify_delivery


def check(result, transport):
    out = result.parent
    report = json.loads(result.read_text())
    rows = json.loads((out / 'requests.json').read_bytes())
    files = json.loads((out / 'files.json').read_bytes())
    assert report['business_peak'] and report['completed']
    assert report['cleanup']['restored'] and report['lanes_cleanup']['stopped'] and report['lab_stopped']
    assert report['lab_environment'] == 'wsl2' and report['allocated_cpus'] == report['vcpus'] == 4
    assert report['clock_preflight']['passed']
    assert sha(transport.read_bytes()) == report['package_sha256']
    with tarfile.open(transport) as bundle:
        for executable, field in [('waf-server', 'server_sha256'), ('event-collector', 'collector_sha256')]:
            assert sha(bundle.extractfile('usr/lib/openwaf/' + executable).read()) == report[field]
    for name, digest in report['sources'].items():
        assert sha((out / 'source' / name).read_bytes()) == digest
    assert report['original_policy']['applications'] == report['restored_policy']['applications']
    assert report['customers_before'] == report['customers_after']
    for name in ('orders', 'order_detail'):
        assert report['store_before'][name] == report['store_after'][name]
    raw = (out / 'resources.jsonl').read_bytes()
    assert sha(raw) == report['capture']['resources_sha256']
    samples = [json.loads(line) for line in raw.splitlines()]
    assert all(sample['processes']['gateway']['executable']['sha256'] == report['server_sha256']
               for sample in samples)

    assert len(rows) == 1 + sum(phase['requests'] for phase in report['phases'])
    assert len(rows) == report['final_status']['summary']['requests']
    assert len(report['phases']) == 3
    offset = 1
    gates = []
    for phase, (name, rate, shared) in zip(report['phases'], (
            ('business-baseline', 2, False), ('business-peak', 6, False), ('business-shared-source', 6, True))):
        assert phase['name'] == name and phase['shared_nat'] == shared and phase['seconds'] == 60
        batch = rows[offset:offset + phase['requests']]
        offset += len(batch)
        assert Counter(str(row['status']) for row in batch) == phase['statuses']
        assert phase['after']['summary']['requests'] - phase['before']['summary']['requests'] == len(batch)
        assessment = assess_business(batch, phase['errors'], rate, 60)
        assert phase['business'] == json.loads(json.dumps(assessment))
        for app in ('dolibarr', 'prestashop'):
            peer = '127.0.0.2' if shared or app == 'dolibarr' else '127.0.0.3'
            assert {row['peer'] for row in batch if row['app'] == app and row['role'] == 'business'} == {peer}
        browser_raw = (out / phase['browser_result']).read_bytes()
        assert sha(browser_raw) == phase['browser_result_sha256']
        browser = json.loads(browser_raw)
        assert browser['passed'] == phase['browser_passed'] and len(browser['waves']) == 4
        assert resources(raw.decode(), phase['guest_begin'], phase['guest_end'], 4) == phase['resources']
        gates.append(phase['business']['passed'] and phase['responsiveness_passed']
                     and phase['coverage_passed'] and phase['resource_budget_passed']
                     and phase['proxy_errors'] == 0 and phase['latency']['navigation_p95_ms'] <= 2000)

    committed = [item for item in files if item['committed']]
    probe = report['files_verified']
    assert probe['passed'] and len(committed) == probe['files']
    assert sum(item['bytes'] for item in committed) == probe['bytes']
    assert probe['refused_files_absent'] == len(files) - len(committed)
    delivery = verify_delivery(out, rows, report)
    assert delivery == report['delivery_reconciled']
    assert all(gates) == report['passed']
    observations = [sample['storage_observation'] for sample in samples if 'storage_observation' in sample]
    observed = [item for item in observations if item['available']]
    transport_errors = Counter(item['export']['error_class'] for item in observed if not item['export']['healthy'])
    storage = report['final_status']['storage']
    return dict(evidence_verified=True, profile_qualified=all(gates), requests=len(rows),
                verified_uploads=len(committed), verified_upload_bytes=probe['bytes'], delivery=delivery,
                export_failures=storage['export']['failures'], max_write_attempt_ms=storage['max_commit_ms'],
                exporter_observation_samples=len(observed), exporter_unhealthy_samples=dict(transport_errors))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('result', type=Path)
    parser.add_argument('transport', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.result, args.transport), indent=2))
