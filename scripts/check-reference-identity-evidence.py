"""Check the captured local-reference IdP recovery without promoting pilot entry."""
import argparse
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from deployment_host import evaluate
from deployment_preflight import document, read
from m4_identity_client import public_keys

spec = importlib.util.spec_from_file_location('deployment_recovery_evidence',
    Path(__file__).with_name('check-deployment-recovery-evidence.py'))
deployment = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deployment)

CHECKS = {
    'protocol_sso', 'source_canaries', 'local_mfa_with_provider',
    'existing_session_during_outage', 'outage_canaries', 'cold_discovery_failed_closed',
    'local_mfa_during_outage', 'restarted_outage_canaries', 'provider_recovered',
    'signing_keys_preserved', 'schema_data_restored_exactly', 'restored_sso',
    'restored_canaries', 'restored_local_mfa',
    'restored_tls_and_client_credentials_active', 'asset_recovery_sso',
    'asset_recovery_canaries', 'asset_recovery_local_mfa',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def proof(report, files):
    assert report['passed'] is True and report['scope'] == 'local-reference-identity-recovery'
    for field in ('business_pilot_started', 'actual_deployment_qualified',
                  'human_factor_custody_qualified', 'capacity_qualification', 'continuous_pilot_qualified'):
        assert report[field] is False
    progress = document(files['progress.json'])
    assert progress['scope'] == 'local-reference-identity'
    assert progress['active_cohort'] == 'restored'
    assert all(progress['completed_' + phase] is True for phase in ('source', 'outage', 'restore', 'assets'))
    assert all(progress[field] is False for field in ('business_pilot_started',
        'actual_deployment_qualified', 'human_factor_custody_qualified'))
    checks = progress['checks']
    assert set(checks) == CHECKS
    for name, value in checks.items():
        if name in ('protocol_sso', 'provider_recovered', 'restored_sso', 'asset_recovery_sso'):
            assert value == dict(assured_sso=True, role='viewer', username='reference-sso', pkce=True, scoped=True)
        elif name.endswith('canaries'):
            assert value == dict(dolibarr=True, prestashop=True)
        else:
            assert value is True
    deployment.browser_proof(progress['phases'])
    for phase, browser in progress['phases'].items():
        assert browser == document(files['browser-' + phase + '.json'])
        assert browser['runner_sha256'] == sha(files['identity-recovery.cjs'])
        assert browser['ca_sha256'] == sha(files['root.pem'])
    for kind in ('schema', 'data'):
        source = files['provider.source.' + kind + '.sql']
        assert source and source == files['provider.restored.' + kind + '.sql']
    assert document(files['provider.source.keys.json']) == public_keys(document(files['provider.restored.keys.json']))
    config = document(files['authentication.json'])
    assert config['origin'] == 'https://console.jiro.test:32818'
    assert config['oidc']['issuer'] == 'https://idp.jiro.test:32821/realms/openwaf-lab'
    assert config['oidc']['client_id'] == 'openwaf' and config['oidc']['required_acr'] == '2'
    active = document(files['active-deployment.json'])
    assets = '/var/lib/owaf-joint-066eb686/identity-20261117/restored-identity-assets'
    assert active['identity_assets'] == assets
    assert active['authentication_config'] == assets + '/authentication.json'
    assert config['oidc']['client_secret_file'] == assets + '/client-secret'
    assert len(files['client-secret.before.private']) >= 32
    assert files['client-secret.before.private'] == files['client-secret.restored.private']
    assert files['provider-chain.before.pem'] == files['provider-chain.restored.pem'] == files['provider.pem'] + files['issuer.pem']
    assert report['gateway_authentication_config'] == active['authentication_config']
    assert document(files['security-policy.json'])['require_admin_mfa'] is True
    host = document(files['host.json'])
    assert host['passed'] is True and all(evaluate(host['facts'], report['server_sha256']).values())
    manifest = document(files['monitoring-manifest.json'])
    discovery = files['discovery.json']
    assert document(discovery)['issuer'] == config['oidc']['issuer']
    canary = next(item for item in manifest['canaries'] if item['name'] == 'identity_discovery')
    assert canary['url'] == config['oidc']['issuer'] + '/.well-known/openid-configuration'
    assert canary['status'] == 200 and canary['sha256'] == sha(discovery)
    assert manifest['schema'] == 1 and report['observation_mode'] == 'lab_observation'
    containers = document(files['containers.json'])
    assert set(containers) == {'source-db', 'source-idp', 'restored-db', 'restored-idp'}
    for label, container in containers.items():
        kind = label.rsplit('-', 1)[1]
        assert container['memory'] == (512 << 20 if kind == 'db' else 1 << 30)
        assert container['pids_limit'] == 256 and container['internal_network'] is True
        assert container['port_bindings'] == {} and container['log_config'] == {
            'Type': 'json-file', 'Config': {'max-size': '5m', 'max-file': '2'}}
        assert container['running'] is label.startswith('restored-')
        assert re.fullmatch(r'sha256:[a-f0-9]{64}', container['image'])
        assert container['image'] == containers['source-' + kind]['image']
        if label.startswith('restored-'):
            assert container['restart_policy'] == 'unless-stopped'
            if kind == 'idp':
                assert container['certificate_mount'] == assets + '/provider-certs'
    return dict(browser_phases=4, business_canaries=2, checkpoint_schema_and_data_equal=True,
                signing_keys_preserved=True, enforced_mfa=True)


def certificate(files):
    executable = shutil.which('openssl')
    if executable is None and os.name == 'nt':
        candidate = Path(r'C:\Program Files\Git\usr\bin\openssl.exe')
        if candidate.is_file():
            executable = str(candidate)
    if executable is None:
        raise RuntimeError('OpenSSL is required for certificate verification')
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in ('root.pem', 'issuer.pem', 'provider.pem'):
            (root / name).write_bytes(files[name])
        def verify(hostname):
            return subprocess.run([executable, 'verify', '-CAfile', str(root / 'root.pem'),
                '-untrusted', str(root / 'issuer.pem'), '-verify_hostname', hostname,
                str(root / 'provider.pem')], capture_output=True, timeout=20).returncode
        assert verify('idp.jiro.test') == 0 and verify('wrong.jiro.test') != 0


def check(path):
    if not __debug__:
        raise RuntimeError('verification requires assertions')
    report = document(read(path))
    assert 1 <= len(report['files']) <= 32
    files = {}
    for name, expected in report['files'].items():
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or name in ('.', '..'):
            raise ValueError('unsafe evidence member')
        payload = read(path.parent / name)
        assert sha(payload) == expected
        files[name] = payload
    assert sum(map(len, files.values())) <= 32 << 20
    result = proof(report, files)
    certificate(files)
    rejected = 0
    for field in ('passed', 'business_pilot_started', 'actual_deployment_qualified',
                  'human_factor_custody_qualified', 'capacity_qualification', 'continuous_pilot_qualified'):
        changed = copy.deepcopy(report)
        changed[field] = not changed[field]
        try:
            proof(changed, files)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError('invalid qualification claim accepted')
    for name in ('provider.restored.schema.sql', 'provider.restored.data.sql', 'identity-recovery.cjs', 'root.pem',
                 'client-secret.restored.private', 'provider-chain.restored.pem', 'browser-restored.json'):
        changed = dict(files, **{name: b'changed captured evidence'})
        try:
            proof(report, changed)
        except (AssertionError, ValueError):
            rejected += 1
        else:
            raise AssertionError('altered captured evidence accepted')
    return dict(passed=True, **result, negative_claims_rejected=rejected)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    arguments = parser.parse_args()
    import json
    print(json.dumps(check(arguments.report), indent=2))
