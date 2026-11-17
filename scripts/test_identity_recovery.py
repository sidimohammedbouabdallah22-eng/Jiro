"""Certificate-bound form destinations and identity-client protocol fixtures."""
import unittest
import importlib.util
import json
import sqlite3
import copy
import tempfile
import subprocess
import sys
from m4_identity_browser import browser_executable
from pathlib import Path
from pathlib import PurePosixPath

from m4_identity_client import Client, Forms, otp, public_keys
from m4_identity_recovery_guest import relocate_collector_unit

spec = importlib.util.spec_from_file_location('deployment_evidence', Path(__file__).with_name('check-deployment-recovery-evidence.py'))
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)


class IdentityRecoveryTests(unittest.TestCase):
    def test_sso_checks_the_selected_deployment_scope_and_preserves_defaults(self):
        from unittest.mock import Mock
        for username, applications in [('qa-viewer', ['qa-0']), ('reference-sso', ['erp'])]:
            session = Client.__new__(Client)
            session.provider = 'https://idp.jiro.test'
            session.api = Mock(side_effect=[
                {'url': session.provider + '/authorize?code_challenge_method=S256&state=value&nonce=value'},
                dict(username=username, authentication_method='oidc', strong_authentication=True, role='viewer'),
                {'applications': [{'application_id': value} for value in applications]},
            ])
            def form(field):
                return ('<form method="post" action="https://idp.jiro.test/login"><input name="' + field + '"></form>').encode()
            session.request = Mock(side_effect=[('', form('username')), ('', form('otp')), ('', b'')])
            arguments = {} if username == 'qa-viewer' else dict(username=username, application_ids=applications)
            self.assertTrue(session.sso('fixture-password', 'fixture-factor', **arguments)['scoped'])

    def test_sso_rejects_an_extra_application_from_the_provider_session(self):
        from unittest.mock import Mock
        session = Client.__new__(Client)
        session.provider = 'https://idp.jiro.test'
        session.api = Mock(side_effect=[
            {'url': session.provider + '/authorize?code_challenge_method=S256&state=value&nonce=value'},
            dict(username='reference-sso', authentication_method='oidc', strong_authentication=True, role='viewer'),
            {'applications': [{'application_id': 'erp'}, {'application_id': 'shop'}]},
        ])
        def form(field):
            return ('<form method="post" action="https://idp.jiro.test/login"><input name="' + field + '"></form>').encode()
        session.request = Mock(side_effect=[('', form('username')), ('', form('otp')), ('', b'')])
        with self.assertRaises(AssertionError):
            session.sso('fixture-password', 'fixture-factor', username='reference-sso', application_ids=['erp'])

    def test_guarded_capture_cannot_hide_forced_or_missing_cleanup(self):
        report=dict(sources={'scripts/owned_vm_watch.py':'fixture'},cleanup=dict(forced_poweroff=False,vm_powered_off=True,serial_kernel_panic=False))
        evidence.cleanup_proof(report)
        for mutate in [lambda r:r['cleanup'].update(forced_poweroff=True),lambda r:r['cleanup'].update(serial_kernel_panic=True),
                       lambda r:r.pop('cleanup'),lambda r:r.update(failure_type='TimeoutError')]:
            changed=copy.deepcopy(report);mutate(changed)
            with self.assertRaises(AssertionError): evidence.cleanup_proof(changed)

    def test_owned_assertion_entrypoints_refuse_optimized_python(self):
        for name in ['qualify-deployment-recovery.py', 'prepare-identity-browser.py']:
            result=subprocess.run([sys.executable,'-O',str(Path(__file__).with_name(name)),'--help'],capture_output=True,text=True,timeout=20)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('requires assertions',result.stderr)

    def test_headless_only_install_resolves_actual_pinned_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);metadata=root/'node_modules/playwright-core/browsers.json'
            metadata.parent.mkdir(parents=True)
            metadata.write_text(json.dumps(dict(browsers=[dict(name='chromium-headless-shell',revision='1248')])))
            executable=root/'browsers/chromium_headless_shell-1248/chrome-headless-shell-linux64/chrome-headless-shell'
            executable.parent.mkdir(parents=True);executable.write_bytes(b'owned fixture')
            self.assertEqual(browser_executable(root),executable)
            executable.unlink()
            with self.assertRaises(AssertionError): browser_executable(root)
            metadata.write_text(json.dumps(dict(browsers=[dict(name='chromium-headless-shell',revision='../escape')])))
            with self.assertRaises(AssertionError): browser_executable(root)

    def test_browser_proof_rejects_trust_scope_and_coverage_shortcuts(self):
        browsers = {}
        for phase in ['source', 'outage', 'restored', 'restored-local']:
            local = phase in ['outage', 'restored-local']
            checks = dict(untrusted_ca_rejected=True, wrong_hostname_rejected=True,
                trusted_https_loaded=True, logout_revoked=True)
            checks.update(dict(password_only_no_privileged_session=True, local_mfa_ui_recovery=True)
                          if local else dict(sso_ui_and_scope=True))
            if phase == 'outage': checks['provider_outage_no_session'] = True
            browsers[phase] = dict(passed=True, phase=phase, ignore_https_errors=False,
                private_homes_removed=True, browser_user='qualifier', browser_executable_sha256='a'*64,
                browser_version='156.0.8078.4', checks=checks,
                identity=dict(role='administrator' if local else 'viewer', method='local' if local else 'oidc',
                    strong=True, secure_cookie=True))
            if phase == 'outage': browsers[phase]['provider_start_status'] = 503
        evidence.browser_proof(browsers)
        mutations = [lambda b:b['source'].update(ignore_https_errors=True),
            lambda b:b['source']['checks'].update(untrusted_ca_rejected=False),
            lambda b:b['restored']['identity'].update(role='administrator'),
            lambda b:b['outage']['checks'].update(password_only_no_privileged_session=False),
            lambda b:b['outage']['checks'].update(provider_outage_no_session=False),
            lambda b:b['outage'].update(provider_start_status=200),
            lambda b:b['restored-local'].update(browser_executable_sha256='b'*64),
            lambda b:b.pop('restored-local')]
        for mutate in mutations:
            changed=copy.deepcopy(browsers);mutate(changed)
            with self.assertRaises(AssertionError): evidence.browser_proof(changed)

    def test_checkpoint_accounts_for_pending_delivery_without_accepting_loss(self):
        sender, receiver = sqlite3.connect(':memory:'), sqlite3.connect(':memory:')
        self.addCleanup(sender.close)
        self.addCleanup(receiver.close)
        sender.executescript('CREATE TABLE events(id TEXT,data BLOB); CREATE TABLE export_outbox(id TEXT,data BLOB);')
        receiver.executescript('CREATE TABLE collected_events(id TEXT,data BLOB); CREATE TABLE collector_totals(records INTEGER,occurrences INTEGER); INSERT INTO collector_totals VALUES(1,1);')
        for name in ['delivered', 'pending']:
            raw = json.dumps(dict(id=name, occurrences=1)).encode()
            sender.execute('INSERT INTO events VALUES(?,?)', (name, raw))
            target = receiver if name == 'delivered' else sender
            table = 'collected_events' if name == 'delivered' else 'export_outbox'
            target.execute('INSERT INTO '+table+' VALUES(?,?)', (name, raw))
        self.assertEqual(evidence.reconcile_events(sender, receiver, 2, True)[1], 1)
        raw=sender.execute("SELECT data FROM events WHERE id='pending'").fetchone()[0]
        receiver.execute("INSERT INTO collected_events VALUES('pending',?)",(raw,))
        receiver.execute('UPDATE collector_totals SET records=2,occurrences=2')
        self.assertEqual(evidence.reconcile_events(sender, receiver, 2, True)[1], 1)
        with self.assertRaises(AssertionError): evidence.reconcile_events(sender, receiver, 2)
        receiver.execute("UPDATE collected_events SET data=? WHERE id='pending'",(b'conflicting receipt',))
        with self.assertRaises(AssertionError): evidence.reconcile_events(sender, receiver, 2, True)
        receiver.execute("DELETE FROM collected_events WHERE id='pending'")
        receiver.execute('UPDATE collector_totals SET records=1,occurrences=1')
        with self.assertRaises(AssertionError):
            evidence.reconcile_events(sender, receiver, 2)
        sender.execute('DELETE FROM export_outbox')
        with self.assertRaises(AssertionError):
            evidence.reconcile_events(sender, receiver, 2, True)
        receiver.execute("INSERT INTO collected_events SELECT 'pending', ?", (b'altered',))
        with self.assertRaises(AssertionError):
            evidence.reconcile_events(sender, receiver, 2, True)
        receiver.execute("UPDATE collected_events SET data=? WHERE id='pending'", (sender.execute("SELECT data FROM events WHERE id='pending'").fetchone()[0],))
        receiver.execute('UPDATE collector_totals SET records=2,occurrences=2')
        self.assertEqual(evidence.reconcile_events(sender, receiver, 2)[1], 0)

    def test_key_set_order_is_irrelevant_but_duplicate_identity_refused(self):
        keys = [{'kid':'first', 'n':'a'}, {'kid':'second', 'n':'b'}]
        self.assertEqual(public_keys({'keys':keys}), public_keys({'keys':list(reversed(keys))}))
        with self.assertRaises(ValueError):
            public_keys({'keys':[keys[0], keys[0]]})

    def test_collector_database_and_sandbox_move_together(self):
        root = PurePosixPath('/var/lib/owaf-m2-1234abcd')
        restored = root/'restored'
        before = f'ExecStart=collector -db={root}/collector/events.db\nReadWritePaths={root}/collector\n'
        after = relocate_collector_unit(before, root, restored)
        self.assertIn(f'-db={restored}/state/collector.db', after)
        self.assertIn(f'ReadWritePaths={restored}/state', after)
        self.assertNotIn(str(root/'collector'), after)

    def test_form_decodes_action_and_preserves_hidden_state(self):
        text = '<form method="post" action="https://idp.jiro.test/login?a=1&amp;b=2"><input name="username"><input name="session_code" value="bound"></form>'
        form = Forms(text).login('username', 'https://idp.jiro.test')
        self.assertEqual(form['action'], 'https://idp.jiro.test/login?a=1&b=2')
        self.assertEqual(form['fields']['session_code'], 'bound')

    def test_form_refuses_external_origin_and_plain_http(self):
        for url in ['https://other.test/login', 'http://idp.jiro.test/login']:
            with self.subTest(url=url), self.assertRaises(ValueError):
                Forms('<form method="post" action="'+url+'"><input name="otp"></form>').login('otp', 'https://idp.jiro.test')

    def test_ambiguous_login_forms_refused(self):
        form = '<form method="post" action="https://idp.jiro.test/login"><input name="otp"></form>'
        with self.assertRaises(ValueError):
            Forms(form + form).login('otp', 'https://idp.jiro.test')

    def test_hmac_counter_vector_and_base32_agree(self):
        self.assertEqual(otp('12345678901234567890', 1), '287082')
        self.assertEqual(otp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1, encoded=True), '287082')



class DeploymentHostTests(unittest.TestCase):
    def facts(self):
        return dict(service=dict(ActiveState='active',SubState='running',MainPID='42',User='openwaf',Group='openwaf',
            MemoryMax='2147483648',TasksMax='256',LimitNOFILE='8192',LimitNOFILESoft='8192',NoNewPrivileges='yes',
            ProtectSystem='strict',ProtectHome='yes',PrivateTmp='yes',PrivateDevices='yes',CapabilityBoundingSet=''),
            process_status=dict(Uid=[1001]*4,NoNewPrivs=1,CapEff=0,CapBnd=0),running_sha256='a'*64,installed_sha256='a'*64,
            expected_executable_path=True,expected_policy_path=True,policy_unchanged=True,same_process=True)

    def test_host_checks_reject_binary_policy_process_or_privilege_drift(self):
        from deployment_host import evaluate
        self.assertTrue(all(evaluate(self.facts(),'a'*64).values()))
        mutations=[lambda f:f.update(running_sha256='b'*64),lambda f:f.update(installed_sha256='b'*64),
            lambda f:f.update(expected_executable_path=False),lambda f:f.update(expected_policy_path=False),
            lambda f:f.update(policy_unchanged=False),lambda f:f.update(same_process=False),
            lambda f:f['process_status'].update(Uid=[0]*4),lambda f:f['process_status'].update(CapEff=1),
            lambda f:f['process_status'].update(NoNewPrivs=0),lambda f:f['service'].update(ProtectSystem='no'),
            lambda f:f['service'].update(MemoryMax='infinity'),lambda f:f['service'].update(TasksMax='18446744073709551615')]
        for mutate in mutations:
            facts=self.facts();mutate(facts);self.assertFalse(all(evaluate(facts,'a'*64).values()))

    def test_host_stat_parser_handles_spaces_and_parentheses(self):
        from deployment_host import start_ticks
        self.assertEqual(start_ticks(b'42 (name with ) spaces) S '+b'0 '*18+b'123 0'),123)
        with self.assertRaises(ValueError):start_ticks(b'42 (short) S 0')

    def test_only_unique_absolute_config_argument_is_observed(self):
        from deployment_host import config_argument
        with tempfile.TemporaryDirectory() as directory:
            config=Path(directory)/'policy.json';config.write_text('{}')
            expected=config.resolve()
            self.assertEqual(config_argument(('waf\0-config='+str(config)+'\0-admin-token=do-not-report\0').encode()),expected)
            self.assertEqual(config_argument(('waf\0-config\0'+str(config)+'\0').encode()),expected)
            for raw in [b'waf\0-config=relative\0',b'waf\0-config\0',('waf\0-config='+str(config)+'\0-config='+str(config)+'\0').encode()]:
                with self.assertRaises(ValueError):config_argument(raw)

    def test_service_query_is_fixed_and_bounded(self):
        from unittest.mock import patch
        import deployment_host as host
        values={key:'' for key in host.PROPERTIES};values.update(self.facts()['service'])
        result=subprocess.CompletedProcess([],0,('\n'.join(k+'='+v for k,v in values.items())+'\n').encode(),b'')
        with patch.object(host.subprocess,'run',return_value=result) as command:
            self.assertEqual(host.properties('openwaf.service'),values)
            self.assertEqual(command.call_args.kwargs['timeout'],10)
            self.assertNotIn('ExecStart',command.call_args.args[0][-1])
        with self.assertRaises(ValueError):host.properties('arbitrary.service')
        result.stdout+=b'MainPID=77\n'
        with patch.object(host.subprocess,'run',return_value=result),self.assertRaises(ValueError):host.properties('openwaf.service')

    def test_owned_business_gateway_query_is_explicit_and_bounded(self):
        from unittest.mock import patch
        import deployment_host as host
        values={key:'' for key in host.PROPERTIES}
        result=subprocess.CompletedProcess([],0,('\n'.join(k+'='+v for k,v in values.items())+'\n').encode(),b'')
        unit='owaf-joint-066eb686-gateway.service'
        with patch.object(host.subprocess,'run',return_value=result) as command:
            self.assertEqual(host.properties(unit),values)
            self.assertIn(unit,command.call_args.args[0])
            self.assertEqual(command.call_args.kwargs['timeout'],10)
        for invalid in ['owaf-joint-066eb686-collector.service','owaf-joint-invalid-gateway.service',
                        '--all','owaf-joint-066eb686-gateway.service\nopenwaf.service']:
            with self.subTest(unit=invalid),self.assertRaises(ValueError):
                host.properties(invalid)

    def test_independent_host_proof_rejects_cached_success_and_promotion(self):
        from deployment_host import evaluate
        facts=self.facts();item=dict(schema=1,kind='linux-service-observation',scope='lab',passed=True,
            facts=facts,checks=evaluate(facts,'a'*64),server_sha256='a'*64,policy_sha256='b'*64,
            host_identity_sha256='c'*64,boot_identity_sha256='d'*64,process_start_ticks=100,
            resources={key:int(facts['service'][key]) for key in ['MemoryMax','TasksMax','LimitNOFILE','LimitNOFILESoft']},
            platform_stability_qualified=False,capacity_qualification=False,actual_deployment_qualified=False)
        observations=dict(source=item,restored=copy.deepcopy(item));evidence.host_proof(observations,'a'*64)
        for mutate in [lambda o:o['restored']['facts'].update(same_process=False),
            lambda o:o['source'].update(platform_stability_qualified=True),
            lambda o:o['restored'].update(boot_identity_sha256='e'*64),lambda o:o['restored'].update(checks={})]:
            changed=copy.deepcopy(observations);mutate(changed)
            with self.assertRaises(AssertionError):evidence.host_proof(changed,'a'*64)

if __name__ == '__main__':
    unittest.main()
