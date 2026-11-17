"""Verify signed-token and revocation evidence from the owned reference deployment."""
import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from deployment_host import evaluate
from deployment_preflight import document, read
from m4_identity_client import public_keys

CHECKS = {
    'warm_sso', 'rotation_preserved_existing_session', 'new_signing_key_active',
    'old_verification_key_retained', 'new_key_sso_without_gateway_restart',
    'viewer_cannot_change_accounts', 'monitoring_token_cannot_change_accounts',
    'unlink_revokes_existing_session', 'unlinked_subject_new_login_rejected',
    'rebind_does_not_revive_retired_session', 'local_disable_revokes_two_sessions',
    'local_disable_blocks_new_login', 'local_disable_survives_gateway_restart',
    'reenable_does_not_revive_retired_sessions', 'provider_disable_blocks_new_login',
    'provider_disable_preserves_bounded_existing_session', 'expired_cookie_replay_rejected',
    'local_revocation_during_provider_disable', 'local_mfa_during_provider_disable',
    'provider_settings_restored', 'local_account_restored', 'provider_rotation_survives_restart',
    'final_sso', 'final_local_mfa', 'business_canaries', 'audit_lifecycle_records_present',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def openssl():
    executable = shutil.which('openssl')
    if executable is None and os.name == 'nt':
        candidate = Path(r'C:\Program Files\Git\usr\bin\openssl.exe')
        if candidate.is_file():
            executable = str(candidate)
    if executable is None:
        raise RuntimeError('OpenSSL is required for token signature verification')
    return executable


def decode_segment(value):
    if not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise ValueError('invalid compact token segment')
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def signed_token(payload, keys, expected):
    if len(payload) > 65536:
        raise ValueError('oversized captured identity token')
    parts = payload.decode('ascii').split('.')
    assert len(parts) == 3
    header, claims = (document(decode_segment(value)) for value in parts[:2])
    assert header['alg'] == 'RS256' and header['kid'] == expected['kid']
    key = public_keys(keys)[header['kid']]
    assert key['kty'] == 'RSA' and key.get('use', 'sig') == 'sig'
    assert key.get('alg', 'RS256') == 'RS256'
    assert claims['iss'] == expected['issuer'] and claims['sub'] == expected['subject']
    assert claims['aud'] in ('openwaf', ['openwaf']) and claims['nonce'] == expected['nonce']
    assert claims['acr'] == '2'
    assert all(type(claims[field]) is int for field in ('iat', 'exp', 'auth_time'))
    assert claims['iat'] <= expected['observed_at'] + 1 < claims['exp']
    assert 0 <= claims['iat'] - claims['auth_time'] <= 300
    certificate = base64.b64decode(key['x5c'][0], validate=True)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / 'certificate.der').write_bytes(certificate)
        (root / 'signature').write_bytes(decode_segment(parts[2]))
        (root / 'message').write_bytes((parts[0] + '.' + parts[1]).encode('ascii'))
        public = subprocess.run([openssl(), 'x509', '-inform', 'DER', '-in', str(root / 'certificate.der'),
            '-pubkey', '-noout'], capture_output=True, timeout=20, check=True).stdout
        (root / 'public.pem').write_bytes(public)
        checked = subprocess.run([openssl(), 'dgst', '-sha256', '-verify', str(root / 'public.pem'),
            '-signature', str(root / 'signature'), str(root / 'message')], capture_output=True, timeout=20)
        assert checked.returncode == 0
    return dict(kid=header['kid'], signature_verified=True, assurance='2')


def audit_chain(payload):
    assert payload.endswith(b'\n')
    previous = ''
    records = []
    escape = str.maketrans({'&': r'\u0026', '<': r'\u003c', '>': r'\u003e',
                           '\u2028': r'\u2028', '\u2029': r'\u2029'})
    for line in payload.splitlines():
        record = document(line)
        order = ('sequence', 'id', 'correlation', 'time', 'operation', 'actor', 'outcome',
                 'status', 'revision', 'resource', 'previous', 'hash')
        assert list(record) == [field for field in order if field in record]
        canonical = json.dumps(record, separators=(',', ':'), ensure_ascii=False).translate(escape).encode()
        assert line == canonical
        assert record['sequence'] == len(records) + 1 and record.get('previous', '') == previous
        encoded = json.dumps(dict(record, hash=''), separators=(',', ':'), ensure_ascii=False).translate(escape).encode()
        assert sha(encoded) == record['hash'] and record['id'] and record['correlation']
        previous = record['hash']
        records.append(record)
    return records


def proof(report, files):
    assert report['passed'] is True and report['scope'] == 'local-reference-identity-lifecycle'
    for field in ('business_pilot_started', 'actual_deployment_qualified', 'capacity_qualification',
                  'human_factor_custody_qualified', 'continuous_pilot_qualified'):
        assert report[field] is False
    assert set(report['checks']) == CHECKS and all(value is True for value in report['checks'].values())
    assert report['before_kid'] != report['after_kid']
    before, after = (document(files[name]) for name in ('jwks-before.json', 'jwks-after.json'))
    assert report['before_kid'] in public_keys(before)
    assert {report['before_kid'], report['after_kid']} <= set(public_keys(after))
    for phase, keys in [('before', before), ('after', after)]:
        expected = report['token_probes'][phase]
        assert expected['kid'] == report[phase + '_kid']
        assert expected['issuer'] == 'https://idp.jiro.test:32821/realms/openwaf-lab'
        signed_token(files['token-' + phase + '.private.jwt'], keys, expected)
    for name in ('host-before.json', 'host-after-rotation.json', 'host-final.json'):
        host = document(files[name])
        assert host['passed'] and all(evaluate(host['facts'], report['server_sha256']).values())
    warm, rotated = (document(files[name]) for name in ('host-before.json', 'host-after-rotation.json'))
    for field in ('process_start_ticks', 'boot_identity_sha256', 'host_identity_sha256'):
        assert warm[field] == rotated[field]
    expiry = report['expiry']
    assert expiry['token_lifespan_seconds'] == 30 and 0 < expiry['remaining_at_issue'] <= 31
    assert expiry['checked_at'] > expiry['cookie_expires']
    assert expiry['explicit_cookie_replay_status'] == 401
    settings = document(files['provider-settings.json'])
    assert settings['before'] == settings['after'] and settings['after']['user_enabled'] is True
    assert settings['active_after_restart'] == report['after_kid']
    account = document(files['local-account-final.json'])
    assert account['username'] == 'reference-sso' and account['role'] == 'viewer' and account['disabled'] is False
    assert len(account['access']['application_ids']) == 1
    assert account['oidc'] == [dict(issuer=report['token_probes']['after']['issuer'], subject=report['subject'])]
    assert document(files['security-policy.json'])['require_admin_mfa'] is True
    for label, phase in [('after-rotation', 'source'), ('disabled-provider-local', 'restored-local'), ('final', 'restored')]:
        browser = document(files['browser-' + label + '.json'])
        assert browser['passed'] and browser['phase'] == phase and browser['ignore_https_errors'] is False
        assert browser['private_homes_removed'] is True and browser['browser_user'] == 'qualifier'
        assert browser['runner_sha256'] == sha(files['identity-recovery.cjs'])
        assert browser['ca_sha256'] == sha(files['root.pem'])
        local = label == 'disabled-provider-local'
        expected = {'untrusted_ca_rejected', 'wrong_hostname_rejected', 'trusted_https_loaded', 'logout_revoked'}
        expected |= {'password_only_no_privileged_session', 'local_mfa_ui_recovery'} if local else {'sso_ui_and_scope'}
        assert set(browser['checks']) == expected and all(value is True for value in browser['checks'].values())
        assert browser['identity'] == dict(role='administrator' if local else 'viewer',
            method='local' if local else 'oidc', strong=True, secure_cookie=True)
    prefix = files['audit-prefix.jsonl']
    records = audit_chain(prefix + files['audit-delta.jsonl'])
    audit = records[len(prefix.splitlines()):]
    assert len(audit) == report['audit_delta_records'] > 0
    for operation in ('account.activate', 'account.oidc.bind', 'session.oidc'):
        assert any(item['operation'] == operation and item['outcome'] == 'success' for item in audit)
    assert any(item['operation'] == 'session.oidc' and item['outcome'] == 'failed' for item in audit)
    for item in audit:
        if item['operation'] in ('account.activate', 'account.oidc.bind') and item['outcome'] == 'success':
            assert item['actor'].startswith('account ') and item['actor'] != 'account bootstrap'
    assert files['provider-current.schema.sql'] and files['provider-current.data.sql']
    return dict(passed=True, signed_tokens_verified=2, browser_phases=3,
                lifecycle_checks=len(CHECKS), audit_delta_records=len(audit))


def check(path):
    if not __debug__:
        raise RuntimeError('verification requires assertions')
    report = document(read(path))
    assert 1 <= len(report['files']) <= 32
    files = {}
    for name, expected in report['files'].items():
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or name in ('.', '..'):
            raise ValueError('unsafe evidence member')
        files[name] = read(path.parent / name)
        assert sha(files[name]) == expected
    assert sum(map(len, files.values())) <= 32 << 20
    result = proof(report, files)
    rejected = 0
    for field in ('passed', 'business_pilot_started', 'actual_deployment_qualified',
                  'capacity_qualification', 'human_factor_custody_qualified', 'continuous_pilot_qualified'):
        changed = copy.deepcopy(report)
        changed[field] = not changed[field]
        try:
            proof(changed, files)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError('overstated lifecycle qualification accepted')
    for name in ('token-before.private.jwt', 'token-after.private.jwt', 'audit-delta.jsonl',
                 'provider-settings.json', 'local-account-final.json', 'identity-recovery.cjs'):
        changed = dict(files, **{name: b'altered captured evidence'})
        try:
            proof(report, changed)
        except (AssertionError, ValueError, KeyError):
            rejected += 1
        else:
            raise AssertionError('altered lifecycle evidence accepted')
    for phase in ('before', 'after'):
        payload = files['token-' + phase + '.private.jwt']
        parts = payload.decode().split('.')
        claims = document(decode_segment(parts[1]))
        claims['sub'] = 'substituted-subject'
        parts[1] = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b'=').decode()
        try:
            signed_token('.'.join(parts).encode(), document(files['jwks-' + phase + '.json']),
                         dict(report['token_probes'][phase], subject='substituted-subject'))
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError('invalid identity-token signature accepted')
    for mutate in (
        lambda value: value.update(after_kid=value['before_kid']),
        lambda value: value['expiry'].update(checked_at=value['expiry']['cookie_expires'] - 1),
        lambda value: value['expiry'].update(explicit_cookie_replay_status=200),
    ):
        changed = copy.deepcopy(report)
        mutate(changed)
        try:
            proof(changed, files)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError('invalid rotation or expiry claim accepted')
    result['negative_claims_rejected'] = rejected
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    print(json.dumps(check(parser.parse_args().report), indent=2))
