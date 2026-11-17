import copy
import importlib.util
from pathlib import Path
import unittest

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


class Evidence(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(checker.check(fixture())['passed'])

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
