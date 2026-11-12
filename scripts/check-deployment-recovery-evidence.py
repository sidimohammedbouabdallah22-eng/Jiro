"""Independently verify the named TLS/Keycloak recovery capture."""
import argparse
import copy
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile

from m4_business_recovery_guest import digest, member_path
from deployment_host import evaluate as host_checks, finite as host_finite


CHECKS = {'tls_untrusted_and_wrong_name_rejected', 'expiring_certificate_degraded_while_tls_valid',
    'expired_reload_retained_valid_and_renewal_activated', 'administration_certificate_warning_rejection_and_recovery',
    'provider_outage_local_mfa_and_traffic', 'provider_signing_keys_and_database_restored',
    'restored_local_mfa_enforcement_and_traffic'}


def host_proof(observations,server):
    assert set(observations)=={'source','restored'}
    identity=set();boots=set()
    for item in observations.values():
        assert item['schema']==1 and item['kind']=='linux-service-observation' and item['scope']=='lab'
        assert item['passed'] is True and item['server_sha256']==server
        assert item['checks']==host_checks(item['facts'],server) and all(item['checks'].values())
        assert item['resources']=={key:int(item['facts']['service'][key]) for key in ['MemoryMax','TasksMax','LimitNOFILE','LimitNOFILESoft']}
        assert all(host_finite(str(value)) for value in item['resources'].values())
        assert item['platform_stability_qualified'] is item['capacity_qualification'] is item['actual_deployment_qualified'] is False
        for key in ['policy_sha256','host_identity_sha256','boot_identity_sha256']:
            assert re.fullmatch('[a-f0-9]{64}',item[key])
        assert type(item['process_start_ticks']) is int and item['process_start_ticks']>0
        identity.add(item['host_identity_sha256']);boots.add(item['boot_identity_sha256'])
    assert len(identity)==len(boots)==1


def browser_proof(browsers):
    assert set(browsers) == {'source', 'outage', 'restored', 'restored-local'}
    executable = set()
    versions = set()
    for phase, result in browsers.items():
        assert result['passed'] and result['phase'] == phase
        assert result['ignore_https_errors'] is False and result['private_homes_removed'] is True
        assert result['browser_user'] == 'qualifier'
        assert re.fullmatch(r'[a-f0-9]{64}', result['browser_executable_sha256'])
        executable.add(result['browser_executable_sha256']); versions.add(result['browser_version'])
        expected = {'untrusted_ca_rejected', 'wrong_hostname_rejected', 'trusted_https_loaded', 'logout_revoked'}
        local = phase in ['outage', 'restored-local']
        expected |= {'password_only_no_privileged_session', 'local_mfa_ui_recovery'} if local else {'sso_ui_and_scope'}
        if phase == 'outage':
            expected.add('provider_outage_no_session')
            assert result['provider_start_status'] == 503
        assert set(result['checks']) == expected and all(value is True for value in result['checks'].values())
        assert result['identity'] == dict(role='administrator' if local else 'viewer',
            method='local' if local else 'oidc', strong=True, secure_cookie=True)
    assert len(executable) == len(versions) == 1


def cleanup_proof(report):
    assert not report.get('failure_type') and not report.get('cleanup_error')
    assert not report.get('cleanup',{}).get('forced_poweroff',False)
    assert not report.get('cleanup',{}).get('serial_kernel_panic',False)
    if 'scripts/owned_vm_watch.py' in report.get('sources',{}):
        assert 'cleanup' in report
        cleanup=report['cleanup']
        assert set(cleanup)=={'forced_poweroff','vm_powered_off','serial_kernel_panic'}
        assert all(type(value) is bool for value in cleanup.values())
        assert cleanup['vm_powered_off'] is True


def proof(report):
    assert report['passed'] and report['vm_powered_off']
    cleanup_proof(report)
    native = report['drill']
    if 'scripts/deployment_host.py' in report.get('sources',{}):
        host_proof(native['host_observations'],report['server_sha256'])
    assert native['passed'] and native['protocol_client']
    assert native['browser_qualification'] == bool(report.get('browser_requested', False))
    if native['browser_qualification']:
        browser_proof(native['browsers'])
        assert native['guest']['cpus'] == report['vm_profile']['cpus'] > 0
        assert report['vm_profile']['memory_mib'] >= 4096
        assert native['guest']['architecture'] == 'x86_64' and native['guest']['kernel']
    assert not native['business_pilot_started'] and not native['real_operator_delivery_qualified']
    assert set(native['checks']) == CHECKS and all(native['checks'].values())
    assert native['origin'].startswith('https://console.jiro.test:')
    assert native['issuer'].startswith('https://idp.jiro.test:') and native['issuer'].endswith('/realms/openwaf-lab')
    assert native['package_sha256'] == report['package_sha256'] and native['server_sha256'] == report['server_sha256']
    assert set(native['source_containers']) == set(native['restored_containers']) == {'db', 'idp'}
    assert set(native['source_containers'].values()).isdisjoint(native['restored_containers'].values())
    for key in ['source_sso', 'restored_sso']:
        result = native[key]
        assert result == dict(assured_sso=True, role='viewer', username='qa-viewer', pkce=True, scoped=True)
    status = native['status']
    assert status['administration_certificate']['enabled'] and status['administration_certificate']['healthy']
    assert not status['administration_certificate']['expiring']
    assert status['storage']['healthy'] and status['storage']['export']['healthy']
    assert all(status['storage'][key] == 0 for key in ['queue_dropped', 'write_failed', 'ingest_timeouts', 'pending_writes'])
    assert status['storage']['export']['pending_records'] == status['audit_export']['pending_records'] == 0


def sha(data):
    return hashlib.sha256(data).hexdigest()


def database(data):
    connection = sqlite3.connect(':memory:')
    connection.deserialize(data)
    assert connection.execute('PRAGMA integrity_check').fetchone() == ('ok',)
    return connection


def reconcile_events(sender, receiver, count, allow_pending=False):
    events = dict(sender.execute('SELECT id,data FROM events'))
    delivered = dict(receiver.execute('SELECT id,data FROM collected_events'))
    pending = dict(sender.execute('SELECT id,data FROM export_outbox'))
    assert len(events) == count
    assert not pending or allow_pending
    # At-least-once export can stop after receipt but before acknowledgement
    # cleanup. Overlapping IDs are valid only when BOTH copies match the event.
    assert events.keys() == delivered.keys() | pending.keys()
    assert all(events.get(key) == value for records in [delivered, pending] for key, value in records.items())
    assert receiver.execute('SELECT records,occurrences FROM collector_totals').fetchone() == (
        len(delivered), sum(json.loads(raw)['occurrences'] for raw in delivered.values()))
    return events, len(pending)


def verify_certificates(data):
    executable = shutil.which('openssl')
    if executable is None and os.name == 'nt':
        candidate = Path(r'C:\Program Files\Git\usr\bin\openssl.exe')
        if candidate.is_file():
            executable = str(candidate)
    if executable is None:
        raise RuntimeError('OpenSSL is required for independent chain verification')
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in ['root', 'issuer', 'initial', 'renewed', 'expiring', 'expired']:
            (root/(name+'.pem')).write_bytes(data['authority/'+name+'.pem'])
        def run(args, payload=None):
            return subprocess.run([executable, *[str(v) for v in args]], input=payload,
                                  capture_output=True, timeout=20)
        common = ['verify', '-CAfile', root/'root.pem', '-untrusted', root/'issuer.pem']
        for name in ['initial', 'renewed', 'expiring']:
            assert run([*common, '-verify_hostname', 'console.jiro.test', root/(name+'.pem')]).returncode == 0
        assert run([*common, root/'expired.pem']).returncode != 0
        assert run([*common, '-verify_hostname', 'wrong.jiro.test', root/'renewed.pem']).returncode != 0
        expected = data['authority/renewed.pem'] + data['authority/issuer.pem']
        assert data['restored-assets/cert.pem'] == expected == data['source-tls-retained/cert.pem']
        assert data['source-admin-tls-retained/cert.pem'] == expected
        certificate_key = run(['x509', '-in', root/'renewed.pem', '-pubkey', '-noout'])
        private_key = run(['pkey', '-pubout'], data['restored-assets/key.pem'])
        assert certificate_key.returncode == private_key.returncode == 0 and certificate_key.stdout == private_key.stdout
        assert run(['x509', '-in', root/'initial.pem', '-fingerprint', '-sha256', '-noout']).stdout != run(['x509', '-in', root/'renewed.pem', '-fingerprint', '-sha256', '-noout']).stdout


def check(path, package):
    report = json.loads(path.read_text())
    proof(report)
    out = path.parent
    assert digest(package) == report['package_sha256'] == Path(str(package)+'.sha256').read_text().split()[0]
    with tarfile.open(package) as archive:
        server = sha(archive.extractfile('usr/lib/openwaf/waf-server').read())
    assert server == report['server_sha256']
    for relative, expected in report['sources'].items():
        assert digest(out/'source'/Path(relative).name) == expected
    captured = out/'identity-evidence.private.tar.gz'
    assert captured.stat().st_size < 512 << 20 and digest(captured) == report['drill']['capture_sha256']
    with tarfile.open(captured) as archive:
        members = archive.getmembers()
        assert len(members) < 5000 and len({m.name for m in members}) == len(members)
        assert sum(m.size for m in members) < 512 << 20
        assert all((m.isfile() or m.isdir()) and member_path(m.name) == m.name for m in members)
        data = {member.name:archive.extractfile(member).read() for member in members if member.isfile()}
        metadata = {member.name:member for member in members}
    native = dict(report['drill'])
    native.pop('capture_sha256')
    assert json.loads(data['identity-report.json']) == native
    for relative, expected in report['sources'].items():
        assert sha(data['measurement-sources/'+Path(relative).name]) == expected
    if b'from deployment_host import snapshot' in data['measurement-sources/m4_identity_recovery_guest.py']:
        assert 'scripts/deployment_host.py' in report['sources']
        assert digest(Path(__file__).with_name('deployment_host.py'))==report['sources']['scripts/deployment_host.py']
    if b'from owned_vm_watch import OwnedVMWatch' in data['measurement-sources/qualify-deployment-recovery.py']:
        assert 'scripts/owned_vm_watch.py' in report['sources']
        cleanup_proof(report)
        assert json.loads((out/'vm-cleanup.json').read_text())==report['cleanup']
        assert b'Kernel panic - not syncing:' not in (out/'serial.private.log').read_bytes()
        before=json.loads((out/'vm-before.private.json').read_text())
        assert int(before['cpus'])==report['vm_profile']['cpus'] and int(before['memory'])==report['vm_profile']['memory_mib']
    if native['browser_qualification']:
        runtime = data['measurement-sources/browser-runtime.json']
        assert sha(runtime) == report['browser_runtime_sha256'] == digest(out/'source/browser-runtime.json')
        for phase, result in native['browsers'].items():
            assert result == json.loads(data['browser-'+phase+'.json'])
            assert result['runtime'] == json.loads(runtime)
            assert result['runtime']['playwright'] == '1.64.1'
            assert result['ca_sha256'] == sha(data['trust/root.pem'])
            assert result['runner_sha256'] == sha(data['measurement-sources/identity-recovery.cjs'])
    verify_certificates(data)
    for kind in ['schema', 'data']:
        assert data['provider.source.'+kind+'.sql'] == data['provider.restored.'+kind+'.sql']
    before_keys, after_keys = json.loads(data['provider.source.keys.json']), json.loads(data['provider.restored.keys.json'])
    assert before_keys == after_keys and sha(json.dumps(after_keys, sort_keys=True).encode()) == native['public_keys_sha256']
    for name, expected in native['asset_sha256'].items():
        assert sha(data['restored-assets/'+name]) == expected
        assert metadata['restored-assets/'+name].mode == (0o600 if name.endswith('token') else 0o640)
    assert data['restored-assets/client-secret'] == data['source-client-secret-retained']
    realm = json.loads(data['realm.private.json'])
    assert realm['sslRequired'] == 'all' and realm['clients'][0]['publicClient'] is False
    assert realm['clients'][0]['secret'].encode() == data['restored-assets/client-secret']
    source_auth = json.loads(data['authentication.json'])
    restored_auth = json.loads(data['restored-assets/authentication.json'])
    tag = out.name.rsplit('-', 1)[1]
    root = '/var/lib/owaf-m2-'+tag
    source_auth['oidc']['client_secret_file'] = root+'/restored-assets/client-secret'
    assert source_auth == restored_auth
    assert restored_auth['origin'] == native['origin'] and restored_auth['oidc']['issuer'] == native['issuer']
    assert restored_auth['oidc']['required_acr'] == '2'
    checkpoint = json.loads(data['waf-checkpoint/manifest.json'])
    assert checkpoint['scope'] == 'coordinated'
    for member in checkpoint['files']:
        raw = data['waf-checkpoint/'+member['path']]
        assert sha(raw) == member['sha256'] and len(raw) == member['size']
        if member['role'] in ['policy', 'history']:
            assert data['restored/'+member['path']] == raw
        elif member['role'] == 'credential':
            assert data['restored-assets/admin-token'] == raw
        elif member['role'] == 'audit':
            assert data['restored/state/policy.json.audit.jsonl'].startswith(raw)
    if 'scripts/deployment_host.py' in report['sources']:
        for phase in ['source','restored']:
            observation=native['host_observations'][phase]
            assert observation==json.loads(data['host-'+phase+'.json'])
            prefix='waf-checkpoint' if phase=='source' else 'restored'
            assert observation['policy_sha256']==sha(data[prefix+'/state/policy.json'])
    assert sha(data['restored/bin/waf-server']) == server
    before = json.loads(data['waf-checkpoint/state/policy.json.accounts.json'])
    after = json.loads(data['restored/state/policy.json.accounts.json'])
    assert before['require_admin_mfa'] and after['require_admin_mfa']
    assert after['revision'] > before['revision']
    after['revision'] = before['revision']
    old_admin = next(user for user in before['accounts'] if user['username'] == 'qa-admin')
    new_admin = next(user for user in after['accounts'] if user['username'] == 'qa-admin')
    assert new_admin['mfa_last_step'] > old_admin['mfa_last_step']
    new_admin['mfa_last_step'] = old_admin['mfa_last_step']
    assert before == after
    original_events = None
    checkpoint_pending = None
    checkpoint_overlap = None
    for prefix, count in [('waf-checkpoint/state/', 2), ('restored/state/', 4)]:
        sender, receiver = database(data[prefix+'events.db']), database(data[prefix+'collector.db'])
        try:
            events, pending = reconcile_events(sender, receiver, count, allow_pending=original_events is None)
            if original_events is None:
                checkpoint_pending = pending
                pending_ids = {row[0] for row in sender.execute('SELECT id FROM export_outbox')}
                received_ids = {row[0] for row in receiver.execute('SELECT id FROM collected_events')}
                checkpoint_overlap = len(pending_ids & received_ids)
            if original_events is not None:
                assert all(events.get(key) == value for key,value in original_events.items())
            original_events = events
        finally:
            sender.close()
            receiver.close()
    records = [json.loads(line) for line in data['restored/state/policy.json.audit.jsonl'].splitlines()]
    receiver = database(data['audit/events.db'])
    try:
        for record in records:
            row = receiver.execute('SELECT data FROM collected_events WHERE id=?', (record['id'],)).fetchone()
            assert row and json.loads(row[0]) == record
    finally:
        receiver.close()
    assert any(record['operation'] == 'admin.certificate.activate' and record['outcome'] == 'success' for record in records)
    assert root+'/restored/bin/waf-server' in data['restored-gateway.service'].decode()
    events_unit = data['restored-events.service'].decode()
    assert root+'/restored/state/collector.db' in events_unit and 'ReadWritePaths='+root+'/restored/state' in events_unit
    mutations = [lambda r:r.update(passed=False), lambda r:r.update(vm_powered_off=False),
        lambda r:r['drill']['checks'].update(administration_certificate_warning_rejection_and_recovery=False),
        lambda r:r['drill']['checks'].update(provider_signing_keys_and_database_restored=False),
        lambda r:r['drill']['restored_sso'].update(role='administrator'),
        lambda r:r['drill'].update(real_operator_delivery_qualified=True),
        lambda r:r['drill']['status']['administration_certificate'].update(healthy=False)]
    if native['browser_qualification']:
        mutations += [lambda r:r['drill']['browsers']['source'].update(ignore_https_errors=True),
            lambda r:r['drill']['browsers']['outage']['checks'].update(provider_outage_no_session=False),
            lambda r:r['drill']['browsers']['restored']['identity'].update(role='administrator'),
            lambda r:r['drill']['browsers'].pop('restored-local'),
            lambda r:r['vm_profile'].update(cpus=r['vm_profile']['cpus']+1)]
    if 'scripts/owned_vm_watch.py' in report['sources']:
        mutations += [lambda r:r['cleanup'].update(forced_poweroff=True),lambda r:r.pop('cleanup')]
    if 'scripts/deployment_host.py' in report['sources']:
        mutations += [lambda r:r['drill']['host_observations']['source']['facts'].update(running_sha256='0'*64),
            lambda r:r['drill']['host_observations']['restored']['facts']['service'].update(MemoryMax='infinity'),
            lambda r:r['drill']['host_observations']['restored']['facts'].update(same_process=False),
            lambda r:r['drill'].pop('host_observations')]
    for mutate in mutations:
        changed = copy.deepcopy(report)
        mutate(changed)
        try:
            proof(changed)
        except (AssertionError,KeyError):
            continue
        raise AssertionError('invalid deployment recovery proof accepted')
    return dict(passed=True, checker_sha256=digest(Path(__file__)), verified_private_ca_chain=True,
        confidential_client_and_signing_keys_restored=True, local_mfa_preserved=True,
        security_events=4, checkpoint_pending_events=checkpoint_pending,
        checkpoint_received_pending_overlap=checkpoint_overlap,
        audit_records=len(records), negative_claims_rejected=len(mutations),
        guarded_shutdown='scripts/owned_vm_watch.py' in report['sources'],
        protocol_client=True, browser_qualification=native['browser_qualification'], real_operator_delivery_qualified=False,
        business_pilot_started=False,host_service_observed='scripts/deployment_host.py' in report['sources'])


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('verification requires assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--package', type=Path, required=True)
    args = parser.parse_args()
    result = check(args.report, args.package)
    (args.report.parent/'verification.json').write_text(json.dumps(result,indent=2)+'\n')
    (args.report.parent/'source/check-deployment-recovery-evidence.py').write_bytes(Path(__file__).read_bytes())
    print(json.dumps(result,indent=2))
