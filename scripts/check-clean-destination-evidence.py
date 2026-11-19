"""Check business and post-phone recovery observations with explicit OS scope."""
import argparse
import json
from pathlib import Path

from deployment_host import evaluate
from deployment_preflight import document, read

SERVER = '20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb'
POLICY = '350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94'
PACKAGE = '29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9'
CHECKS = {
    'selected_baseline_members_verified', 'database_schema_and_rows_match',
    'application_volumes_match', 'account_audit_event_and_collector_bytes_match',
    'separate_restored_volumes', 'post_phone_native_bytes_match',
    'human_factor_restored', 'post_phone_credential_preserved',
    'source_and_destination_disjoint', 'restored_deployment_active',
    'older_baseline_credential_rejected', 'revoked_token_still_rejected',
    'administrator_mfa_policy_restored', 'restored_local_mfa',
    'restored_sso_and_scope', 'rotated_signing_key_preserved',
    'both_business_canaries_pass', 'service_identity_and_hardening',
    'source_containers_remain_stopped', 'current_source_cohort_stopped',
    'startup_driver_restores_destination',
}


def subject_values(rows, field):
    return {value for row in rows for value in
            (row[field] if isinstance(row[field], list) else [row[field]])}


def check(report):
    if not __debug__:
        raise RuntimeError('Evidence checks require Python assertions')
    assert type(report['schema']) is int and report['schema'] == 1
    observed = report['observation']
    fresh_os = observed['scope'] == 'fresh-guest-os-combined-recovery'
    assert fresh_os or observed['scope'] == 'same-host-clean-destination-combined-recovery'
    checks = CHECKS
    if fresh_os:
        checks = CHECKS - {'source_and_destination_disjoint', 'source_containers_remain_stopped',
                           'current_source_cohort_stopped'} | {'checkpoint_images_imported_into_empty_daemon'}
        fresh = report['fresh_os']
        assert fresh['same_physical_windows_host'] is True
        assert fresh['source_vm_uuid'] != fresh['destination_vm_uuid']
        assert len(fresh['source_machine_sha256']) == len(fresh['destination_machine_sha256']) == 64
        assert fresh['source_machine_sha256'] != fresh['destination_machine_sha256']
        assert fresh['clean_application_paths'] is True and fresh['clean_service_identity'] is True
        assert fresh['ssh_reboot_verified'] is True
        boot = fresh['post_restore_boot']
        assert boot['passed'] is True and boot['strict_ssh_after_reboot'] is True
        assert boot['before_boot_id'] and boot['before_boot_id'] != boot['after_boot_id']
        assert boot['machine_sha256'] == fresh['destination_machine_sha256']
        assert boot['startup_target_enabled'] is True and boot['post_boot_qualification_passed'] is True
        assert set(boot['services']) == {'jiro-fresh-reference.target', 'jiro-observation-apps.service',
            'owaf-joint-066eb686-gateway.service', 'owaf-joint-066eb686-collector.service',
            'jiro-reference-identity-20261117-relay.service'}
        assert all(state == 'active' for state in boot['services'].values())
        assert set(fresh['initial_docker']) == {'images', 'containers', 'volumes'}
        assert all(rows == [] for rows in fresh['initial_docker'].values())
        assert fresh['streamed_restore']['passed'] is True
        assert fresh['streamed_restore']['minimum_host_free_bytes'] >= 5.25 * (1 << 30)
        transfers = {row['member']: row for row in fresh['streamed_restore']['transfers']}
        assert len(transfers) == 2 and set(transfers) == {'images.private.tar.gz', 'dolibarr-volume-1.tar.gz'}
        for name, actual in transfers.items():
            expected = report['baseline_manifest']['files'][name]
            assert actual['matched'] is True
            assert actual['sha256'] == expected['sha256'] and actual['bytes'] == expected['bytes']
        if fresh['streamed_restore'].get('original_attempt_storage_guard_interrupted'):
            assert fresh['streamed_restore']['native_restore_reconciled'] is True
            recovery = fresh['reconciliation']
            assert recovery['host_controller_storage_guard_interrupted'] is True
            assert recovery['native_restore_completed'] is True
            assert recovery['native_progress']['completed_restore'] is True
            assert all(value is True for value in recovery['native_progress']['checks'].values())
            assert fresh['cancellation_verification']['passed'] is True
            assert fresh['cancellation_verification']['parent_and_child_stopped'] is True
        assert fresh['browser_tooling']['matched'] is True
        assert fresh['browser_tooling']['donor'] == fresh['browser_tooling']['target']
        assert report['live_scope'] == 'source_deployment'
        assert observed['fresh_guest_os_qualified'] is True
    assert observed['passed'] is True
    assert observed['fresh_host_qualified'] is False and observed['business_pilot_started'] is False
    assert observed['package_sha256'] == PACKAGE
    assert observed['server_sha256'] == SERVER and observed['policy_sha256'] == POLICY
    assert observed['source_binary'] != observed['destination_binary']
    source, destination = observed['source'], observed['destination']
    assert len(source) == len(destination) == 6
    assert len(subject_values(source, 'id')) == len(subject_values(destination, 'id')) == 6
    assert all(row['running'] is fresh_os for row in source)
    assert all(row['running'] is True for row in destination)
    for field in ['id', 'volumes', 'networks']:
        assert subject_values(source, field).isdisjoint(subject_values(destination, field))
    assert len(subject_values(destination, 'volumes')) == 5
    assert len(subject_values(destination, 'networks')) == 3
    baseline = report['baseline_manifest']
    assert set(observed['databases']) == set(baseline['databases']) == {'dolibarr', 'prestashop', 'identity'}
    assert observed['databases'] == {name: {key: row[key] for key in ['schema_sha256', 'data_sha256']}
                                     for name, row in baseline['databases'].items()}
    expected_volumes = {(name, row['destination']): row for name, app in baseline['applications'].items()
                        for row in app['volumes']}
    actual_volumes = {(row['application'], row['destination']): row for row in observed['volumes']}
    assert len(actual_volumes) == len(observed['volumes']) == len(expected_volumes) == 2
    for key, expected in expected_volumes.items():
        actual = actual_volumes[key]
        assert actual['sha256'] == expected['inventory_sha256']
        assert actual['bytes'] == expected['bytes'] and actual['entries'] == expected['entries']
    native = observed['post_phone_native_expected']
    assert {'bin/waf-server', 'state/policy.json', 'state/policy.json.accounts.json',
            'state/policy.json.audit.jsonl', 'state/events.db', 'state/collector.db',
            'private/admin-token.txt'} <= set(native)
    assert native == observed['post_phone_native_before_activation']
    assert native['bin/waf-server'] == SERVER and native['state/policy.json'] == POLICY
    account = observed['human_account']
    assert account['version'] == report['post_phone_human_version']
    assert account['role'] == 'administrator' and account['mfa_enabled'] is True and account['disabled'] is False
    assert observed['administrator_mfa_enforced'] is True
    progress = observed['progress']
    assert all(progress.get('completed_' + phase) is True for phase in ['restore', 'activate', 'qualify'])
    assert set(progress['checks']) == checks and all(value is True for value in progress['checks'].values())
    assert progress['signed_probe']['kid'] == progress['rotated_kid'] == baseline['rotated_kid']
    browsers = report['browsers']
    assert set(browsers) == {'sso', 'local'}
    common = {'untrusted_ca_rejected', 'wrong_hostname_rejected', 'trusted_https_loaded', 'logout_revoked'}
    for name, phase, role, method, extra in [
            ('sso', 'restored', 'viewer', 'oidc', {'sso_ui_and_scope'}),
            ('local', 'restored-local', 'administrator', 'local', {'password_only_no_privileged_session', 'local_mfa_ui_recovery'})]:
        browser = browsers[name]
        assert browser['passed'] is True and browser['phase'] == phase and browser['ignore_https_errors'] is False
        assert set(browser['checks']) == common | extra and all(value is True for value in browser['checks'].values())
        assert browser['ca_sha256'] == baseline['assets']['root.pem']
        assert browser['identity'] == dict(role=role, method=method, strong=True, secure_cookie=True)
    host = observed['host']
    assert host['passed'] is True and all(evaluate(host['facts'], SERVER).values())
    phone = report['human_phone_signin']
    assert phone['passed'] is True and phone == observed['human_phone_signin']
    assert phone['username'] == account['username'] and phone['restored_binary'] == observed['destination_binary']
    assert phone['main_pid'] == int(host['facts']['service']['MainPID'])
    assert phone['binary_sha256'] == SERVER and phone['policy_sha256'] == POLICY
    assert all(phone[key] is True for key in ['password_only_rejected', 'strong_authentication', 'administrator_mfa_enforced'])
    key = report['key_retrieval']
    assert key['passed'] is True and key['independent_retrieval_attested'] is True
    assert key['plaintext'] == report['post_phone_plaintext']
    live = report['live']
    assert live['passed'] is True and live['status']['healthy'] is True
    assert all(row['quick_check'] == 'ok' for row in live['databases'].values())
    assert all(live['databases'][name]['pending'] == 0 for name in ['alerts', 'supervisor'])
    return dict(passed=True, scope=observed['scope'], recovery_checks=len(checks), databases=3,
                volumes=2, browser_phases=2, human_phone_verified=True, key_retrieval_verified=True,
                fresh_guest_os_qualified=fresh_os, fresh_host_qualified=False, business_pilot_started=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(document(read(args.report))), indent=2))
