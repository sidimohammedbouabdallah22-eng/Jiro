import copy
import importlib.util
from pathlib import Path
import unittest
import subprocess
import sys

spec = importlib.util.spec_from_file_location('clean_checker', Path(__file__).with_name('check-clean-destination-evidence.py'))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def fixture():
    server, policy = checker.SERVER, checker.POLICY
    def rows(prefix, running):
        return [dict(id=prefix+str(index), running=running,
                     volumes=[prefix+'v'+str(index)] if index<5 else [],
                     networks=[prefix+'n'+str(index//2)]) for index in range(6)]
    service = dict(MainPID='123', ActiveState='active', SubState='running', User='openwaf', Group='openwaf',
        CapabilityBoundingSet='', NoNewPrivileges='yes', ProtectSystem='strict', ProtectHome='yes',
        PrivateTmp='yes', PrivateDevices='yes', MemoryMax='536870912', TasksMax='256',
        LimitNOFILE='8192', LimitNOFILESoft='8192')
    facts = dict(service=service, process_status=dict(Uid=[988]*4, CapEff=0, CapBnd=0, NoNewPrivs=1),
        running_sha256=server, installed_sha256=server, expected_executable_path=True,
        expected_policy_path=True, policy_unchanged=True, same_process=True)
    databases = {name: dict(schema_sha256='a'*64, data_sha256='b'*64)
                 for name in ['dolibarr', 'prestashop', 'identity']}
    native = {name:'c'*64 for name in ['state/policy.json.accounts.json', 'state/policy.json.audit.jsonl',
        'state/events.db', 'state/collector.db', 'private/admin-token.txt']}
    native.update({'bin/waf-server':server, 'state/policy.json':policy})
    volumes = [dict(application='dolibarr', destination='/volume'+str(index), sha256='d'*64, bytes=10, entries=2)
               for index in range(2)]
    phone = dict(passed=True, username='maintainer', main_pid=123, restored_binary='/new/bin/waf-server',
        binary_sha256=server, policy_sha256=policy, password_only_rejected=True,
        strong_authentication=True, administrator_mfa_enforced=True)
    observed = dict(scope='same-host-clean-destination-combined-recovery', passed=True,
        fresh_host_qualified=False, business_pilot_started=False, package_sha256=checker.PACKAGE,
        server_sha256=server, policy_sha256=policy, source_binary='/old/bin/waf-server',
        destination_binary='/new/bin/waf-server', source=rows('source',False), destination=rows('dest',True),
        databases=databases, volumes=volumes, post_phone_native_expected=native,
        post_phone_native_before_activation=copy.deepcopy(native),
        human_account=dict(username='maintainer', version=52, role='administrator', mfa_enabled=True, disabled=False),
        administrator_mfa_enforced=True, progress=dict(completed_restore=True, completed_activate=True,
            completed_qualify=True, rotated_kid='rotated-key', signed_probe=dict(kid='rotated-key'), checks={name:True for name in checker.CHECKS}),
        host=dict(passed=True,facts=facts), human_phone_signin=copy.deepcopy(phone))
    baseline = dict(rotated_kid='rotated-key', assets={'root.pem':'f'*64}, databases=copy.deepcopy(databases), applications=dict(dolibarr=dict(volumes=[
        dict(destination=row['destination'], inventory_sha256=row['sha256'], bytes=10, entries=2) for row in volumes]),
        prestashop=dict(volumes=[])))
    common = {'untrusted_ca_rejected', 'wrong_hostname_rejected', 'trusted_https_loaded', 'logout_revoked'}
    browsers = {}
    for name, phase, role, method, extra in [
            ('sso','restored','viewer','oidc',{'sso_ui_and_scope'}),
            ('local','restored-local','administrator','local',{'password_only_no_privileged_session','local_mfa_ui_recovery'})]:
        browsers[name] = dict(passed=True,phase=phase,ignore_https_errors=False,
            checks={key:True for key in common|extra},ca_sha256='f'*64,
            identity=dict(role=role,method=method,strong=True,secure_cookie=True))
    plaintext=dict(sha256='e'*64,bytes=100)
    return dict(schema=1, observation=observed, baseline_manifest=baseline, post_phone_human_version=52,
        browsers=browsers, human_phone_signin=phone, key_retrieval=dict(passed=True,independent_retrieval_attested=True,plaintext=plaintext),
        post_phone_plaintext=copy.deepcopy(plaintext), live=dict(passed=True,status=dict(healthy=True),databases=dict(
            evidence=dict(quick_check='ok'), alerts=dict(quick_check='ok',pending=0),supervisor=dict(quick_check='ok',pending=0))))


def fresh_fixture():
    report = fixture()
    observed = report['observation']
    observed.update(scope='fresh-guest-os-combined-recovery', fresh_guest_os_qualified=True)
    for row in observed['source']:
        row['running'] = True
    checks = checker.CHECKS - {'source_and_destination_disjoint', 'source_containers_remain_stopped',
                               'current_source_cohort_stopped'} | {'checkpoint_images_imported_into_empty_daemon'}
    observed['progress']['checks'] = {name: True for name in checks}
    names = ['images.private.tar.gz', 'dolibarr-volume-1.tar.gz']
    report['baseline_manifest']['files'] = {name: dict(sha256='1'*64, bytes=100) for name in names}
    tooling = dict(sha256='2'*64, files=100, bytes=1000)
    report['fresh_os'] = dict(same_physical_windows_host=True,
        source_vm_uuid='98da3d10-4331-481b-a3e0-be09e38dbc7b',
        destination_vm_uuid='0af8de27-cf9c-4f06-84ef-c0ff55ba6f35',
        source_machine_sha256='3'*64, destination_machine_sha256='4'*64,
        clean_application_paths=True, clean_service_identity=True, ssh_reboot_verified=True,
        post_restore_boot=dict(passed=True, strict_ssh_after_reboot=True,
            before_boot_id='previous-boot', after_boot_id='new-boot', machine_sha256='4'*64,
            startup_target_enabled=True, post_boot_qualification_passed=True, services={name:'active' for name in
                ['jiro-fresh-reference.target','jiro-observation-apps.service',
                 'owaf-joint-066eb686-gateway.service','owaf-joint-066eb686-collector.service',
                 'jiro-reference-identity-20261117-relay.service']}),
        initial_docker=dict(images=[], containers=[], volumes=[]),
        streamed_restore=dict(passed=True, minimum_host_free_bytes=6*(1<<30), transfers=[
            dict(member=name, matched=True, sha256='1'*64, bytes=100) for name in names]),
        browser_tooling=dict(matched=True, donor=tooling, target=copy.deepcopy(tooling)))
    report['live_scope'] = 'source_deployment'
    return report


class Evidence(unittest.TestCase):
    def test_optimized_interpreter_rejected(self):
        directory = str(Path(__file__).resolve().parent)
        program = "import sys; sys.path.insert(0, sys.argv[1]); import test_clean_destination_evidence as t; t.checker.check(t.fixture())"
        result = subprocess.run([sys.executable, '-O', '-c', program, directory], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Evidence checks require Python assertions', result.stderr)

    def test_valid(self):
        self.assertTrue(checker.check(fixture())['passed'])

    def test_fresh_os(self):
        result = checker.check(fresh_fixture())
        self.assertTrue(result['fresh_guest_os_qualified'])
        self.assertFalse(result['fresh_host_qualified'])

    def test_reconciled_storage_interruption(self):
        report = fresh_fixture()
        fresh = report['fresh_os']
        fresh['streamed_restore'].update(original_attempt_storage_guard_interrupted=True, native_restore_reconciled=True)
        fresh['reconciliation'] = dict(host_controller_storage_guard_interrupted=True,
            native_restore_completed=True, native_progress=dict(completed_restore=True, checks=dict(restored=True)))
        fresh['cancellation_verification'] = dict(passed=True, parent_and_child_stopped=True)
        self.assertTrue(checker.check(report)['passed'])
        for field, change in [('reconciliation', dict(native_restore_completed=False)),
                              ('cancellation_verification', dict(parent_and_child_stopped=False))]:
            altered = copy.deepcopy(report)
            altered['fresh_os'][field].update(change)
            with self.assertRaises(AssertionError):
                checker.check(altered)

    def test_fresh_os_adverse_claims(self):
        mutations = {
            'same_vm': lambda r: r['fresh_os'].update(destination_vm_uuid=r['fresh_os']['source_vm_uuid']),
            'same_machine': lambda r: r['fresh_os'].update(destination_machine_sha256='3'*64),
            'used_image_cache': lambda r: r['fresh_os']['initial_docker'].update(images=['cached']),
            'existing_state': lambda r: r['fresh_os'].update(clean_application_paths=False),
            'missing_reboot': lambda r: r['fresh_os'].update(ssh_reboot_verified=False),
            'no_restored_reboot': lambda r: r['fresh_os']['post_restore_boot'].update(after_boot_id='previous-boot'),
            'changed_boot_guest': lambda r: r['fresh_os']['post_restore_boot'].update(machine_sha256='0'*64),
            'startup_disabled': lambda r: r['fresh_os']['post_restore_boot'].update(startup_target_enabled=False),
            'collector_did_not_restart': lambda r: r['fresh_os']['post_restore_boot']['services'].update({'owaf-joint-066eb686-collector.service':'inactive'}),
            'disk_reserve': lambda r: r['fresh_os']['streamed_restore'].update(minimum_host_free_bytes=1<<30),
            'bad_image_transfer': lambda r: r['fresh_os']['streamed_restore']['transfers'][0].update(sha256='0'*64),
            'missing_volume_transfer': lambda r: r['fresh_os']['streamed_restore']['transfers'].pop(),
            'changed_browser': lambda r: r['fresh_os']['browser_tooling']['target'].update(sha256='0'*64),
            'physical_host_claim': lambda r: r['observation'].update(fresh_host_qualified=True),
            'unavailable_source': lambda r: r['observation']['source'][0].update(running=False),
            'borrowed_alert_claim': lambda r: r.update(live_scope='destination_deployment'),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                report = fresh_fixture()
                mutate(report)
                with self.assertRaises((AssertionError, KeyError, ValueError)):
                    checker.check(report)

    def test_adverse_claims(self):
        mutations = {
            'boolean_schema':lambda r:r.update(schema=True),
            'failed_browser':lambda r:r['browsers']['sso'].update(passed=False),
            'ignored_tls':lambda r:r['browsers']['local'].update(ignore_https_errors=True),
            'wrong_signing_key':lambda r:r['observation']['progress']['signed_probe'].update(kid='stale-key'),
            'overprivileged_sso':lambda r:r['browsers']['sso']['identity'].update(role='administrator'),
            'fresh_host':lambda r:r['observation'].update(fresh_host_qualified=True),
            'shared_volume':lambda r:r['observation']['destination'][0].update(volumes=['sourcev0']),
            'live_source':lambda r:r['observation']['source'][0].update(running=True),
            'old_native_accounts':lambda r:r['observation']['post_phone_native_before_activation'].update({'state/policy.json.accounts.json':'0'*64}),
            'wrong_database':lambda r:r['observation']['databases']['dolibarr'].update(data_sha256='0'*64),
            'missing_upload':lambda r:r['observation']['volumes'].pop(),
            'revived_old_credential':lambda r:r['observation']['progress']['checks'].update(older_baseline_credential_rejected=False),
            'wrong_human_version':lambda r:r['observation']['human_account'].update(version=45),
            'weak_signin':lambda r:(r['human_phone_signin'].update(strong_authentication=False),r['observation']['human_phone_signin'].update(strong_authentication=False)),
            'wrong_instance':lambda r:(r['human_phone_signin'].update(main_pid=456),r['observation']['human_phone_signin'].update(main_pid=456)),
            'key_custody_missing':lambda r:r['key_retrieval'].update(independent_retrieval_attested=False),
            'wrong_key_point':lambda r:r['key_retrieval']['plaintext'].update(sha256='0'*64),
            'privileged_service':lambda r:r['observation']['host']['facts']['process_status'].update(Uid=[0]*4),
            'pending_alert':lambda r:r['live']['databases']['alerts'].update(pending=1),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                report=fixture()
                mutate(report)
                with self.assertRaises((AssertionError, KeyError, ValueError)):
                    checker.check(report)


if __name__ == '__main__':
    unittest.main()
