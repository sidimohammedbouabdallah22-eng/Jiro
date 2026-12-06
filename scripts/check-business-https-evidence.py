"""Verify a completed owned HTTPS business workload from its raw capture."""
import argparse
from collections import Counter
import json
from pathlib import Path
import tarfile

from business_user_load import localized_customer_note, schedule, summary
from joint_business_lab import resources, sha
from peak_business import verify_delivery


def verify_localized_writes(batch, writes, tag, minutes):
    assert [write['index'] for write in writes] == list(range(minutes)), 'missing localized note readback'
    successful = Counter((row['request_sha256'], row['request_bytes']) for row in batch
                         if row['app'] == 'dolibarr' and row['role'] == 'erp-write' and row['status'] == 200)
    for index in range(minutes):
        note = localized_customer_note(tag, index * 60)
        body = json.dumps({'note_public': note}, ensure_ascii=False).encode('utf-8')
        assert not body.isascii(), 'localized note fixture contains only ASCII'
        assert successful[sha(body), len(body)] == 1, 'missing or duplicate direct UTF-8 note request'
    return minutes


def check(path, transport, compose_preview=None, *, require_localized_notes=False):
    if not __debug__:
        raise RuntimeError('evidence verification requires assertions')
    out = path.parent
    report = json.loads(path.read_bytes())
    rows = json.loads((out/'requests.json').read_bytes())
    assert report['completed'] and report['lab_stopped']
    assert report['cleanup']['restored'] and report['lanes_cleanup']['stopped']
    assert report['lab_environment'] == 'wsl2' and report['clock_preflight']['passed']
    assert sha(transport.read_bytes()) == report['package_sha256']
    with tarfile.open(transport) as archive:
        for executable, digest in [('waf-server', 'server_sha256'), ('event-collector', 'collector_sha256')]:
            assert sha(archive.extractfile('usr/lib/openwaf/' + executable).read()) == report[digest]
    for name, digest in report['sources'].items():
        assert sha((out/'source'/name).read_bytes()) == digest
    assert sha((out/'proxy-ca.pem').read_bytes()) == report['tls_ca_sha256']
    raw=(out/'resources.jsonl').read_bytes()
    assert sha(raw)==report['capture']['resources_sha256']
    samples=[json.loads(line) for line in raw.splitlines()]
    assert all(sample['processes']['gateway']['executable']['sha256']==report['server_sha256']
               for sample in samples)
    if report.get('compose_proof'):
        proof=report['compose_proof']
        assert set(proof)=={'gateway','collector'}
        assert {item['user'] for item in proof.values()}=={'10001:10001'}
        assert len({item['image'] for item in proof.values()})==1
        assert {item['compose_project'] for item in proof.values()}=={'jiro-business-'+out.name.rsplit('-',1)[1]}
        for service, detail in proof.items():
            assert {sample['processes'][service]['pid'] for sample in samples}=={detail['pid']}
        if compose_preview:
            inputs=dict(reversed(line.split()) for line in (compose_preview/'SHA256SUMS').read_text().splitlines())
            for filename in ('jiro-image.tar.gz','image-id.txt'):
                assert sha((compose_preview/filename).read_bytes())==inputs[filename]
            assert {item['image'] for item in proof.values()}=={(compose_preview/'image-id.txt').read_text().strip()}
    else:
        assert compose_preview is None

    phase, = report['phases']
    duration = report['https_minutes'] * 60
    name = phase['name']
    assert name=='https-business' and phase['https'] and phase['seconds']==duration
    assert phase['shared_nat'] and phase['proxy_tunnels'] > 0
    assert phase['active_work_seconds'] <= phase['elapsed_seconds']
    assert phase['guest_end']['monotonic'] - phase['guest_begin']['monotonic'] >= duration
    batch = [row for row in rows if row['label']==name]
    assert Counter(str(row['status']) for row in batch)==phase['statuses']
    assert len(batch)==phase['requests']
    delta=phase['after']['summary']['requests']-phase['before']['summary']['requests']
    assert delta==phase['gateway_request_delta']
    assert delta-len(batch)==phase['unattributed_browser_requests']>0
    assert report['final_status']['summary']['requests']==len(rows)+phase['unattributed_browser_requests']

    replay_raw=(out/(name+'-users.json')).read_bytes()
    assert sha(replay_raw)==phase['users_sha256']
    replay=json.loads(replay_raw)
    assert Counter(app for _,app,_,_ in schedule(*phase['user_mix'],duration)) == replay['offered']
    assert summary(replay)==phase['users']
    assert sum(row['role']=='scale' for row in batch)==len(replay['rows'])
    assert {row['peer'] for row in batch if row['role']=='scale'}=={'127.0.0.2'}
    write_raw=(out/(name+'-writes.json')).read_bytes()
    assert sha(write_raw)==phase['writes_sha256'] and json.loads(write_raw)==phase['writes']
    assert all(write['readback_verified'] for write in phase['writes']['writes'])
    localized_note_roundtrips = None
    if require_localized_notes:
        localized_note_roundtrips = verify_localized_writes(
            batch, phase['writes']['writes'], out.name.rsplit('-', 1)[1], report['https_minutes'])
    browser_raw=(out/phase['browser_result']).read_bytes()
    assert sha(browser_raw)==phase['browser_result_sha256']
    browser=json.loads(browser_raw)
    assert browser['https'] and browser['passed']==phase['browser_passed']
    assert len(browser['waves'])==phase['waves']
    carts=sum(bool(session.get('cart_roundtrip')) for wave in browser['waves'] for session in wave['sessions'])
    assert carts==phase['storefront_cart_roundtrips']
    assert resources(raw.decode(),phase['guest_begin'],phase['guest_end'],4)==phase['resources']
    if report.get('isolated_gateway'):
        assert phase['resources']['gateway_isolated_cpus']=='4-6'
        assert report['gateway_cpu_control']=={'quota_percent':250,'cpu_max':'250000 100000','gomaxprocs':3}

    opening_ok=True
    if duration==1800:
        opening=report['opening_wave']
        data=(out/'https-opening-wave.json').read_bytes()
        assert sha(data)==opening['sha256']
        assert json.loads(data)['offered']=={'dolibarr':100,'prestashop':50}
        assert summary(json.loads(data))==opening['users']
        opening_ok=all(app['passed'] for app in opening['users'].values())
    files=json.loads((out/'files.json').read_bytes())
    committed=[item for item in files if item['committed']]
    checked=report['files_verified']
    assert checked['passed'] and len(committed)==checked['files']
    assert sum(item['bytes'] for item in committed)==checked['bytes']
    assert checked['refused_files_absent']==len(files)-len(committed)
    assert report['original_policy']['applications']==report['restored_policy']['applications']
    assert report['customers_before']==report['customers_after']
    for key in ('orders','order_detail'):
        assert report['store_before'][key]==report['store_after'][key]
    delivery=verify_delivery(out,rows,report)
    assert report['delivery_reconciled']==delivery
    verdict=(all(app['passed'] for app in phase['users'].values()) and phase['responsiveness_passed']
             and phase['coverage_passed'] and phase['resource_budget_passed'] and not phase['errors']
             and phase['latency']['navigation_p95_ms']<=2000 and phase['writes']['restored']
             and len(phase['writes']['writes'])==report['https_minutes'] and carts==phase['waves'] and opening_ok)
    assert verdict==report['target_qualified']==report['passed']
    storage=report['final_status']['storage']
    snapshots=[sample.get('storage_observation', {}) for sample in samples]
    observed=[status for status in snapshots if status.get('available')]
    exporter_errors=Counter(status['export']['error_class'] for status in observed
                            if not status['export']['healthy'])
    result = dict(qualified=verdict,duration_seconds=duration,gateway_requests=report['final_status']['summary']['requests'],
                erp_write_roundtrips=len(phase['writes']['writes']),cart_roundtrips=carts,
                verified_uploads=len(committed),delivery=delivery,export_failures=storage['export']['failures'],
                max_write_attempt_ms=storage['max_commit_ms'],exporter_observation_samples=len(observed),
                exporter_unhealthy_samples=dict(exporter_errors))
    if localized_note_roundtrips is not None:
        result['localized_note_roundtrips'] = localized_note_roundtrips
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('result',type=Path)
    parser.add_argument('transport',type=Path)
    parser.add_argument('--compose-preview',type=Path)
    parser.add_argument('--require-localized-notes', action='store_true',
                        help='Require a direct UTF-8 request and readback for every scheduled ERP note')
    args=parser.parse_args()
    print(json.dumps(check(args.result, args.transport, args.compose_preview,
                           require_localized_notes=args.require_localized_notes), indent=2))
