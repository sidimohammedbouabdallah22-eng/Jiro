"""Verify the bounded coordinated reference restore and its complete checkpoint."""
import argparse
import copy
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import tarfile

from deployment_host import evaluate
from deployment_preflight import document, read

spec = importlib.util.spec_from_file_location('lifecycle_checker', Path(__file__).with_name('check-reference-identity-lifecycle.py'))
lifecycle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lifecycle)

CHECKS = {'coordinated_writers_quiesced', 'checkpoint_verified', 'database_schema_and_rows_match',
    'application_volumes_match', 'account_audit_event_and_collector_bytes_match', 'separate_restored_volumes',
    'restored_deployment_active', 'restored_bootstrap_rotated', 'retired_bootstrap_rejected',
    'revoked_token_still_rejected', 'administrator_mfa_policy_restored', 'restored_local_mfa',
    'restored_sso_and_scope', 'rotated_signing_key_preserved', 'both_business_canaries_pass',
    'service_identity_and_hardening', 'source_containers_remain_stopped'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inventory(value):
    entries = value['entries']
    assert 1 <= len(entries) <= 100000
    encoded = json.dumps(entries, sort_keys=True, separators=(',', ':')).encode()
    assert sha(encoded) == value['sha256']
    assert sum(item.get('bytes', 0) for item in entries.values()) == value['bytes']
    return value['sha256']


def compressed_digest(payload):
    import io
    digest = hashlib.sha256()
    total = 0
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            total += len(block)
            if total > 64 << 20:
                raise ValueError('expanded database evidence budget exceeded')
            digest.update(block)
    return digest.hexdigest()


def checkpoint_archive(path, manifest_sha):
    if path.is_symlink() or path.stat().st_size > 8 << 30:
        raise ValueError('unsafe or oversized checkpoint archive')
    files, manifest, total = {}, None, 0
    with tarfile.open(path, 'r|*') as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            if (name.is_absolute() or '..' in name.parts or '\\' in member.name
                    or not name.parts or name.parts[0] != 'checkpoint'
                    or not (member.isdir() or member.isfile())):
                raise ValueError('unsafe checkpoint member')
            if member.isdir():
                continue
            relative = str(name.relative_to('checkpoint'))
            if relative in files or len(files) >= 4096 or not 0 <= member.size <= 8 << 30:
                raise ValueError('duplicate or oversized checkpoint member')
            total += member.size
            if total > 16 << 30:
                raise ValueError('checkpoint expansion budget exceeded')
            digest = hashlib.sha256()
            with archive.extractfile(member) as stream:
                if relative == 'manifest.json':
                    if member.size > 4 << 20:
                        raise ValueError('oversized checkpoint manifest')
                    raw = stream.read()
                    assert sha(raw) == manifest_sha
                    manifest = document(raw)
                    digest.update(raw)
                else:
                    for block in iter(lambda: stream.read(1 << 20), b''):
                        digest.update(block)
            files[relative] = dict(sha256=digest.hexdigest(), bytes=member.size)
    assert manifest and set(files) == set(manifest['files']) | {'manifest.json'}
    assert all(files[name] == expected for name, expected in manifest['files'].items())
    return dict(files_verified=len(files), expanded_bytes=total)


def proof(report, files):
    assert report['passed'] is True and report['scope'] == 'local-reference-coordinated-restore'
    for field in ('business_pilot_started', 'actual_deployment_qualified', 'fresh_host_qualified',
                  'capacity_qualification', 'human_factor_custody_qualified'):
        assert report[field] is False
    assert set(report['checks']) == CHECKS and all(value is True for value in report['checks'].values())
    assert report['startup_driver_requalified'] is True
    manifest = document(files['checkpoint-manifest.json'])
    assert sha(files['checkpoint-manifest.json']) == report['checkpoint_manifest_sha256']
    assert manifest['frozen'] is True and manifest['rotated_kid'] == report['rotated_kid']
    native = document(files['waf-manifest.json'])
    native_files = {item['path']: item['sha256'] for item in native['files']}
    digests = document(files['restored-file-digests.json'])
    assert set(digests) == {'bin/waf-server', 'state/policy.json', 'state/policy.json.accounts.json',
                           'state/policy.json.audit.jsonl', 'state/events.db', 'state/collector.db'}
    assert all(value == native_files[name] for name, value in digests.items())
    assert digests['bin/waf-server'] == report['server_sha256']
    assert digests['state/policy.json'] == report['policy_sha256']
    assert files['accounts-source.private.json'] == files['accounts-before-start.private.json']
    assert sha(files['accounts-source.private.json']) == native_files['state/policy.json.accounts.json']
    source, current = (document(files[name]) for name in ('accounts-source.private.json', 'accounts-current.private.json'))
    marker = document(files['revoked-token.private.json'])
    assert all(token['id'] != marker['token']['id'] for state in (source, current) for token in state.get('tokens', []))
    assert source['require_admin_mfa'] is current['require_admin_mfa'] is True
    factor = document(files['factor-current.private.json'])
    source_administrator = next(item for item in source['accounts'] if item['username'] == factor['username'])
    source_viewer = next(item for item in source['accounts'] if item['username'] == 'reference-sso')
    for state in (source, current):
        administrator = next(item for item in state['accounts'] if item['username'] == factor['username'])
        assert administrator['mfa_enabled'] is True and administrator['mfa_secret'] == factor['secret']
        assert administrator['hash'] == source_administrator['hash']
        viewer = next(item for item in state['accounts'] if item['username'] == 'reference-sso')
        assert viewer['role'] == 'viewer' and viewer['disabled'] is False and len(viewer['access']['application_ids']) == 1
        assert viewer['access'] == source_viewer['access'] and viewer['oidc'] == source_viewer['oidc']
    assert len(files['bootstrap-current.private']) >= 32
    assert files['bootstrap-current.private'] != files['bootstrap-retired.private']
    assert sha(files['bootstrap-retired.private']) == native_files['private/admin-token.txt']
    for app in ('dolibarr', 'prestashop', 'identity'):
        for kind in ('schema', 'data'):
            assert compressed_digest(files[app + '-restored.' + kind + '.sql.gz']) == manifest['databases'][app][kind + '_sha256']
    for app, spec in manifest['applications'].items():
        for index, expected in enumerate(spec['volumes']):
            before = document(files[app + '-volume-' + str(index) + '.source.inventory.json'])
            after = document(files[app + '-volume-' + str(index) + '.restored.inventory.json'])
            assert inventory(before) == inventory(after) == expected['inventory_sha256']
    containers = document(files['containers.json'])
    assert set(containers) == {'source', 'restored'} and len(containers['source']) == len(containers['restored']) == 6
    source_volumes = set()
    restored_volumes = set()
    for cohort, values in containers.items():
        for value in values:
            assert value['running'] is (cohort == 'restored')
            assert value['internal_network'] is True and not value['port_bindings']
            (source_volumes if cohort == 'source' else restored_volumes).update(value['volumes'])
    assert source_volumes and restored_volumes and source_volumes.isdisjoint(restored_volumes)
    host = document(files['host-restored.json'])
    assert host['passed'] and all(evaluate(host['facts'], report['server_sha256']).values())
    assets = document(files['restored-asset-digests.json'])
    assert set(assets) == set(manifest['assets'])
    assert all(value == manifest['assets'][name] for name, value in assets.items() if name != 'authentication.json')
    for label, phase in [('sso', 'restored'), ('local', 'restored-local')]:
        browser = document(files['browser-' + label + '.json'])
        assert browser['passed'] and browser['phase'] == phase and browser['ignore_https_errors'] is False
        assert browser['private_homes_removed'] and browser['runner_sha256'] == sha(files['identity-recovery.cjs'])
        local = label == 'local'
        assert browser['identity'] == dict(role='administrator' if local else 'viewer', method='local' if local else 'oidc', strong=True, secure_cookie=True)
        expected = {'untrusted_ca_rejected', 'wrong_hostname_rejected', 'trusted_https_loaded', 'logout_revoked'}
        expected |= {'password_only_no_privileged_session', 'local_mfa_ui_recovery'} if local else {'sso_ui_and_scope'}
        assert set(browser['checks']) == expected and all(value is True for value in browser['checks'].values())
        assert browser['ca_sha256'] == sha(files['root.pem'])
    assert report['signed_probe']['kid'] == report['rotated_kid']
    lifecycle.signed_token(files['token-restored.private.jwt'], document(files['jwks-restored.json']), report['signed_probe'])
    active = document(files['active-deployment.json'])
    assert active['policy'].startswith('/var/lib/owaf-joint-066eb686/coordinated-20261117/restored-waf/')
    assert active['authentication_config'].startswith('/var/lib/owaf-joint-066eb686/coordinated-20261117/restored-assets/')
    return dict(passed=True, restore_checks=len(CHECKS), databases=3, browser_phases=2,
                rotated_key_signature_verified=True, separate_volumes=True)


def check(path, archive=None):
    if not __debug__:
        raise RuntimeError('verification requires assertions')
    report = document(read(path))
    assert 1 <= len(report['files']) <= 64
    files = {}
    for name, expected in report['files'].items():
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or name in ('.', '..'):
            raise ValueError('unsafe evidence member')
        files[name] = read(path.parent / name)
        assert sha(files[name]) == expected
    assert sum(map(len, files.values())) <= 32 << 20
    result = proof(report, files)
    rejected = 0
    for field in ('passed', 'business_pilot_started', 'actual_deployment_qualified', 'fresh_host_qualified', 'capacity_qualification', 'human_factor_custody_qualified'):
        changed = copy.deepcopy(report)
        changed[field] = not changed[field]
        try:
            proof(changed, files)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError('overstated restore claim accepted')
    for name in ('accounts-before-start.private.json', 'bootstrap-current.private', 'identity-recovery.cjs', 'token-restored.private.jwt'):
        changed = dict(files, **{name: b'altered captured evidence'})
        try:
            proof(report, changed)
        except (AssertionError, ValueError):
            rejected += 1
        else:
            raise AssertionError('altered restore evidence accepted')
    changed_report = dict(report, startup_driver_requalified=False)
    try:
        proof(changed_report, files)
    except AssertionError:
        rejected += 1
    else:
        raise AssertionError('missing startup qualification accepted')
    for name in ('accounts-current.private.json', 'containers.json'):
        value = document(files[name])
        if name == 'accounts-current.private.json':
            value.setdefault('tokens', []).append(document(files['revoked-token.private.json'])['token'])
        else:
            volume = next(item['volumes'][0] for item in value['source'] if item['volumes'])
            next(item for item in value['restored'] if item['volumes'])['volumes'] = [volume]
        changed = dict(files, **{name: json.dumps(value).encode()})
        try:
            proof(report, changed)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError('revived credential or shared restore volume accepted')
    result['negative_claims_rejected'] = rejected
    if archive is not None:
        result['checkpoint_archive'] = checkpoint_archive(archive, report['checkpoint_manifest_sha256'])
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--checkpoint-archive', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.report, args.checkpoint_archive), indent=2))
